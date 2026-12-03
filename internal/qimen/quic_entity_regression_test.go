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
 mu sync.Mutex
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

type countedDial struct {
 quic atomic.Int64
 tcp atomic.Int64
}

// Verify path selection without replacing the QIMEN client or server:
// accepted tunnel types are inspected using the actual openTunnel method.
func (m *countedDial) open(c *Client,ctx context.Context,server,target string)(net.Conn,string,error){
 conn,err:=c.openTunnel(ctx,server,target)
 if err!=nil{return nil,"none",err}
 if _,ok:=conn.(*quicOnlyStream);ok{m.quic.Add(1);return conn,"quic",nil}
 m.tcp.Add(1);return conn,"tls-tcp",nil
}

func TestEntityFallbackRecoverySOCKS5HTTPS(t *testing.T){
 body:=bytes.Repeat([]byte("QIMEN-real-transport-fallback-integrity-"),4096)
 wantHash:=sha256.Sum256(body)
 var gets atomic.Int64
 upstream:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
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
 wg.Add(2)
 go func(){defer wg.Done();_=server.serveQUICListener(ctx,quicListener)}()
 go func(){
  defer wg.Done()
  for{
   conn,e:=tcpListener.Accept()
   if e!=nil{return}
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
 counter:=&countedDial{}
 target:=upstream.Listener.Addr().String()
 run:=func(name string,expected string){
  t.Helper()
  start:=time.Now()
  probeCtx,done:=context.WithTimeout(ctx,2*time.Second)
  con,path,e:=counter.open(client,probeCtx,addr,target)
  done()
  if e!=nil{t.Fatalf("%s path selection: %v",name,e)}
  _=con.Close()
  if path!=expected{t.Fatalf("%s selected %s, expected %s",name,path,expected)}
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
  t.Logf("ENTITY_AB_JSON {\"phase\":%q,\"selected\":%q,\"success\":true,\"status\":200,\"bytes\":%d,\"sha256\":%q,\"elapsed_ms\":%d,\"udp_dropped\":%d,\"udp_forwarded\":%d}",name,path,len(got),hex.EncodeToString(hash[:]),time.Since(start).Milliseconds(),gate.dropped.Load(),gate.forwarded.Load())
 }
 // Real QUIC should be preferred when the UDP socket responds.
 run("udp-healthy","quic")
 gate.drop.Store(true)
 // All newly created QUIC handshakes time out; TLS/TCP stays live.
 run("udp-blackhole","tls-tcp")
 if gate.dropped.Load()==0{t.Fatal("UDP gate did not actually drop any packets")}
 gate.drop.Store(false)
 time.Sleep(160*time.Millisecond) // greater than configured hold-down
 run("udp-restored","quic")
 if counter.quic.Load()!=2||counter.tcp.Load()!=1{t.Fatalf("path counts quic=%d tcp=%d",counter.quic.Load(),counter.tcp.Load())}
 if gets.Load()!=3{t.Fatalf("expected 3 HTTPS GET requests, got %d",gets.Load())}
 t.Logf("ENTITY_AB_TOTAL {\"success\":3,\"quic\":%d,\"tcp\":%d,\"https_requests\":%d,\"udp_dropped\":%d,\"udp_forwarded\":%d}",counter.quic.Load(),counter.tcp.Load(),gets.Load(),gate.dropped.Load(),gate.forwarded.Load())
 cancel()
 select{case e:=<-clientDone:if e!=nil{t.Fatal(e)};case <-time.After(2*time.Second):t.Fatal("SOCKS client shutdown")}
}
