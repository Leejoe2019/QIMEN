package qimen

import (
 "bytes"
 "context"
 "crypto/sha256"
 "crypto/tls"
 "crypto/x509"
 "encoding/hex"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "net/url"
 "sync"
 "sync/atomic"
 "testing"
 quic "github.com/quic-go/quic-go"
 "time"
)

// quicGate makes only the server's UDP socket silent. TCP stays available
// on the exact same listener address. This is a local process boundary, not
// iptables / network-device configuration or a mocked QIMEN transport.
type quicGate struct {
 net.PacketConn
 drop atomic.Bool
 dropped atomic.Int64
 forwarded atomic.Int64
}
func (g *quicGate) ReadFrom(buf []byte)(int,net.Addr,error){
 for {
  n,addr,err:=g.PacketConn.ReadFrom(buf)
  if err!=nil{return n,addr,err}
  if g.drop.Load(){g.dropped.Add(1);continue}
  g.forwarded.Add(1)
  return n,addr,nil
 }
}
func (g *quicGate) WriteTo(p []byte,addr net.Addr)(int,error){
 if g.drop.Load(){g.dropped.Add(1);return len(p),nil}
 return g.PacketConn.WriteTo(p,addr)
}

func TestEntityFallbackRecoverySOCKS5HTTPS(t *testing.T){
 body:=bytes.Repeat([]byte("QIMEN-real-transport-fallback-integrity-"),4096)
 wantHash:=sha256.Sum256(body)
 var gets,posts atomic.Int64
 postPayload:=bytes.Repeat([]byte("single-post-no-replay-"),1024)
 postHash:=sha256.Sum256(postPayload)
 upstream:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.Method=="POST"{
   posts.Add(1)
   payload,e:=io.ReadAll(io.LimitReader(r.Body,int64(len(postPayload)+1)))
   if e!=nil||sha256.Sum256(payload)!=postHash{
    http.Error(w,"POST integrity error",400);return
   }
   _,_=w.Write([]byte("POST_OK"));return
  }
  if r.Method!="GET"{http.Error(w,"method",405);return}
  gets.Add(1)
  w.Header().Set("Content-Type","application/octet-stream")
  _,_ =w.Write(body)
 }))
 defer upstream.Close()
 pair,roots:=testCert(t)
 tcpListener,err:=tls.Listen("tcp","127.0.0.1:0",&tls.Config{Certificates:[]tls.Certificate{pair},MinVersion:tls.VersionTLS13})
 if err!=nil{t.Fatal(err)}
 addr:=tcpListener.Addr().String()
 udpConn,err:=net.ListenPacket("udp",addr)
 if err!=nil{_ =tcpListener.Close();t.Fatal(err)}
 gate:=&quicGate{PacketConn:udpConn}
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 server:=&Server{Token:"entity-fallback-test-token",TLSConfig:&tls.Config{Certificates:[]tls.Certificate{pair},MinVersion:tls.VersionTLS13}}
 // Native QUIC is instantiated against this real gated UDP PacketConn.
 // The TCP relay accepts independently, exactly as in dual mode.
 quicTLS:=server.TLSConfig.Clone()
 quicTLS.NextProtos=[]string{quicOnlyALPN}
 quicListener,err:=quic.Listen(gate,quicTLS,asymQUICSettings())
 if err!=nil{_ =udpConn.Close();_ =tcpListener.Close();t.Fatal(err)}
 var wg sync.WaitGroup
 var tcpAccepted atomic.Int64
 wg.Add(2)
 go func(){defer wg.Done();_=server.serveQUICListener(ctx,quicListener)}()
 go func(){
  defer wg.Done()
  for{
   conn,e:=tcpListener.Accept()
   if e!=nil{return}
   tcpAccepted.Add(1)
   go server.ServeConn(conn)
  }
 }()
 defer func(){cancel();_ =tcpListener.Close();_ =udpConn.Close();wg.Wait()}()
 // Each request goes through the real SOCKS5 listener, the real QIMEN
 // transport and real HTTPS/TLS upstream; no application bytes are replayed.
 socksAddr:=pickAddr(t)
 client:=&Client{Listen:socksAddr,Servers:[]string{addr},Token:"entity-fallback-test-token",
  TLSConfig:&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS13},TransportMode:"quic-fallback",
  QUICFallback:true,QUICFallbackHoldDown:120*time.Millisecond,DialTimeout:250*time.Millisecond,HelloSplit:"off"}
 clientDone:=make(chan error,1)
 go func(){clientDone<-client.Run(ctx)}()
 _=connectRetry(t,socksAddr).Close()
 endpointRoots:=x509.NewCertPool()
 endpointRoots.AddCert(upstream.Certificate())
 var quicSelected,tcpSelected int
 run:=func(name string,expected string){
  t.Helper()
  start:=time.Now()
  tcpBefore:=tcpAccepted.Load()
  udpBefore:=gate.forwarded.Load()
  dropsBefore:=gate.dropped.Load()
  transport:=&http.Transport{
   Proxy:http.ProxyURL(&url.URL{Scheme:"socks5",Host:socksAddr}),
   TLSClientConfig:&tls.Config{RootCAs:endpointRoots,MinVersion:tls.VersionTLS12},
   DisableKeepAlives:true,
  }
  hc:=&http.Client{Transport:transport,Timeout:4*time.Second}
  response,e:=hc.Get(upstream.URL)
  if e!=nil{t.Fatalf("%s HTTPS SOCKS5: %v",name,e)}
  got,e:=io.ReadAll(response.Body)
  _=response.Body.Close()
  transport.CloseIdleConnections()
  if e!=nil||response.StatusCode!=200{t.Fatalf("%s response read error=%v status=%d",name,e,response.StatusCode)}
  hash:=sha256.Sum256(got)
  if hash!=wantHash{t.Fatalf("%s hash mismatch want=%x got=%x",name,wantHash,hash)}
  tcpDelta:=tcpAccepted.Load()-tcpBefore
  udpDelta:=gate.forwarded.Load()-udpBefore
  dropDelta:=gate.dropped.Load()-dropsBefore
  selected:="quic"
  if tcpDelta>0 {selected="tls-tcp"}
  if selected!=expected {t.Fatalf("%s actual SOCKS path=%s, expected=%s, TCP accepts=%d UDP reads=%d",name,selected,expected,tcpDelta,udpDelta)}
  if selected=="quic" {
   if tcpDelta!=0||udpDelta==0{t.Fatalf("%s QUIC path counters tcp=%d udp=%d",name,tcpDelta,udpDelta)}
   quicSelected++
  }else{
   if tcpDelta!=1||dropDelta==0{t.Fatalf("%s TCP path counters tcp=%d dropped=%d",name,tcpDelta,dropDelta)}
   tcpSelected++
  }
  t.Logf("ENTITY_AB_JSON {\"phase\":%q,\"selected\":%q,\"success\":true,\"status\":200,\"bytes\":%d,\"sha256\":%q,\"elapsed_ms\":%d,\"tcp_accepts\":%d,\"udp_forwarded\":%d,\"udp_dropped\":%d}",name,selected,len(got),hex.EncodeToString(hash[:]),time.Since(start).Milliseconds(),tcpDelta,udpDelta,dropDelta)
 }
 // Real QUIC should be preferred when the UDP socket responds.
 run("udp-healthy","quic")
 gate.drop.Store(true)
 // All newly created QUIC handshakes time out; TLS/TCP stays live.
 run("udp-blackhole","tls-tcp")
 if gate.dropped.Load()==0{t.Fatal("UDP gate did not actually drop any packets")}
 // A POST starts only after TCP fallback is selected. The proxy does not
 // replay already-sent application data or re-issue the HTTP request.
 postTransport:=&http.Transport{
  Proxy:http.ProxyURL(&url.URL{Scheme:"socks5",Host:socksAddr}),
  TLSClientConfig:&tls.Config{RootCAs:endpointRoots,MinVersion:tls.VersionTLS12},
  DisableKeepAlives:true,
 }
 req,e:=http.NewRequest("POST",upstream.URL,bytes.NewReader(postPayload))
 if e!=nil{t.Fatal(e)}
 postResp,e:=(&http.Client{Transport:postTransport,Timeout:4*time.Second}).Do(req)
 if e!=nil{t.Fatalf("POST via TCP fallback failed: %v",e)}
 postResult,e:=io.ReadAll(postResp.Body)
 _=postResp.Body.Close()
 postTransport.CloseIdleConnections()
 if e!=nil||postResp.StatusCode!=200||!bytes.Equal(postResult,[]byte("POST_OK")){
  t.Fatalf("POST response invalid status=%d body=%q err=%v",postResp.StatusCode,postResult,e)
 }
 if posts.Load()!=1{t.Fatalf("POST target received %d requests, expected exactly one",posts.Load())}
 t.Logf("ENTITY_POST_JSON {\"received\":%d,\"payload_bytes\":%d,\"sha256\":%q,\"response\":%q}",posts.Load(),len(postPayload),hex.EncodeToString(postHash[:]),postResult)
 recoveryStarted:=time.Now()
 gate.drop.Store(false)
 time.Sleep(160*time.Millisecond) // greater than configured hold-down
 run("udp-restored","quic")
 t.Logf("ENTITY_RECOVERY_JSON {\"udp_reenabled_to_https_complete_ms\":%d,\"configured_hold_down_ms\":120,\"includes_deliberate_wait_ms\":160}",time.Since(recoveryStarted).Milliseconds())
 if quicSelected!=2||tcpSelected!=1{t.Fatalf("actual SOCKS path counts quic=%d tcp=%d",quicSelected,tcpSelected)}
 if gets.Load()!=3{t.Fatalf("expected 3 HTTPS GET requests, got %d",gets.Load())}
 t.Logf("ENTITY_AB_TOTAL {\"success\":3,\"quic\":%d,\"tcp\":%d,\"https_requests\":%d,\"udp_dropped\":%d,\"udp_forwarded\":%d}",quicSelected,tcpSelected,gets.Load(),gate.dropped.Load(),gate.forwarded.Load())
 // With BOTH TCP and QUIC listeners up, authentication and certificate
 // failures must not downgrade into an authenticated TCP session.
 badRun:=func(name,token string,relayTLS *tls.Config){
  t.Helper()
  badAddr:=pickAddr(t)
  badClient:=&Client{Listen:badAddr,Servers:[]string{addr},Token:token,
   TLSConfig:relayTLS,TransportMode:"quic-fallback",QUICFallback:true,
   DialTimeout:250*time.Millisecond,HelloSplit:"off"}
  badDone:=make(chan error,1)
  go func(){badDone<-badClient.Run(ctx)}()
  _=connectRetry(t,badAddr).Close()
  acceptedBefore:=tcpAccepted.Load()
  requestedBefore:=gets.Load()
  badTransport:=&http.Transport{
   Proxy:http.ProxyURL(&url.URL{Scheme:"socks5",Host:badAddr}),
   TLSClientConfig:&tls.Config{RootCAs:endpointRoots},
   DisableKeepAlives:true,
  }
  response,err:=(&http.Client{Transport:badTransport,Timeout:2*time.Second}).Get(upstream.URL)
  if response!=nil{_ =response.Body.Close()}
  badTransport.CloseIdleConnections()
  if err==nil{t.Fatalf("%s unexpectedly succeeded",name)}
  // The refusal must happen before the TCP control listener is used.
  if tcpAccepted.Load()!=acceptedBefore{t.Fatalf("%s downgraded to TCP: before=%d after=%d",name,acceptedBefore,tcpAccepted.Load())}
  if gets.Load()!=requestedBefore{t.Fatalf("%s reached protected HTTPS target",name)}
  t.Logf("ENTITY_SECURITY_JSON {\"case\":%q,\"rejected\":true,\"tcp_fallbacks\":0,\"target_requests\":0}",name)
  // The entire parent context is cancelled at test cleanup; no background
  // device operations or external network connections exist.
  _=badDone
 }
 badRun("wrong-token","wrong-token",&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS13})
 badRun("untrusted-relay-cert","entity-fallback-test-token",&tls.Config{RootCAs:x509.NewCertPool(),MinVersion:tls.VersionTLS13})
 badRun("tls-verification-disabled","entity-fallback-test-token",&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS13,InsecureSkipVerify:true})
 cancel()
 select{case e:=<-clientDone:if e!=nil{t.Fatal(e)};case <-time.After(2*time.Second):t.Fatal("SOCKS client shutdown")}
}
