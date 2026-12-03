package qimen

import (
 "context"
 "crypto/tls"
 "crypto/x509"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "net/url"
 "strings"
 "sync/atomic"
 "testing"
 "time"
)

func TestQUICConnectFallbackAB(t *testing.T){
 upstream:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){_,_=io.WriteString(w,strings.Repeat("qimen-fallback-",4096))}))
 defer upstream.Close()
 pair,roots:=testCert(t)
 // TCP and UDP independently share numeric port; the normal server owns both.
 addr:=pickAddr(t)
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 server:=&Server{Listen:addr,UDPListen:addr,Token:"fallback-test-token",TLSConfig:&tls.Config{Certificates:[]tls.Certificate{pair},MinVersion:tls.VersionTLS13}}
 done:=make(chan error,1);go func(){done<-server.Run(ctx)}()
 _=connectRetry(t,addr).Close()
 c:=&Client{Servers:[]string{addr},Token:"fallback-test-token",TLSConfig:&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS13},TransportMode:"quic-fallback",QUICFallback:true,QUICFallbackHoldDown:time.Second,DialTimeout:2*time.Second,HelloSplit:"off"}
 started:=time.Now()
 tunnel,err:=c.openTunnel(ctx,addr,strings.TrimPrefix(upstream.URL,"https://"))
 if err!=nil{t.Fatal(err)}
 if _,ok:=tunnel.(*quicOnlyStream);ok{t.Fatal("default server unexpectedly accepted native QUIC-only")}
 _=tunnel.Close()
 if !time.Now().Before(c.fallbackUntil[addr]){t.Fatal("unhealthy QUIC was not placed on hold-down")}
 socksAddr:=pickAddr(t);c.Listen=socksAddr;c.ProbeInterval=time.Hour
 clientDone:=make(chan error,1);go func(){clientDone<-c.Run(ctx)}()
 _=connectRetry(t,socksAddr).Close()
 proxy:=&url.URL{Scheme:"socks5",Host:socksAddr}
 httpClient:=&http.Client{Transport:&http.Transport{Proxy:http.ProxyURL(proxy),TLSClientConfig:&tls.Config{RootCAs:func()*x509.CertPool{p:=x509.NewCertPool();p.AddCert(upstream.Certificate());return p}()}},Timeout:8*time.Second}
 response,err:=httpClient.Get(upstream.URL)
 if err!=nil{t.Fatal(err)}
 b,e:=io.ReadAll(response.Body);_ = response.Body.Close()
 if e!=nil||response.StatusCode!=200||string(b)!=strings.Repeat("qimen-fallback-",4096){t.Fatalf("incomplete fallback response: status=%d bytes=%d err=%v",response.StatusCode,len(b),e)}
 t.Logf("AB_METRIC {\"scenario\":\"quic-unavailable-tcp-healthy\",\"success\":true,\"bytes\":%d,\"elapsed_ms\":%d,\"fallback_hold_down_ms\":1000}",len(b),time.Since(started).Milliseconds())
 cancel()
 select{case e:=<-done:if e!=nil{t.Fatal(e)};case <-time.After(3*time.Second):t.Fatal("server shutdown timed out")}
 select{case e:=<-clientDone:if e!=nil{t.Fatal(e)};case <-time.After(3*time.Second):t.Fatal("client shutdown timed out")}
}

func TestQUICFallbackSecurityAndNoReplay(t *testing.T){
 pair,roots:=testCert(t)
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 sock,err:=net.ListenPacket("udp","127.0.0.1:0");if err!=nil{t.Fatal(err)}
 addr:=sock.LocalAddr().String();_ = sock.Close()
 s:=&Server{UDPListen:addr,QUICUDPOnly:true,Token:"accepted-token",TLSConfig:&tls.Config{Certificates:[]tls.Certificate{pair},MinVersion:tls.VersionTLS13}}
 done:=make(chan error,1);go func(){done<-s.Run(ctx)}()
 var accepted atomic.Int32
 // A target accepts only for a successfully authenticated session.
 target,err:=net.Listen("tcp","127.0.0.1:0");if err!=nil{t.Fatal(err)};defer target.Close()
 go func(){for {conn,e:=target.Accept();if e!=nil{return};accepted.Add(1);_ = conn.Close()}}()
 c:=&Client{Servers:[]string{addr},Token:"wrong-token",TLSConfig:&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS13},TransportMode:"quic-fallback",QUICFallback:true,DialTimeout:800*time.Millisecond,HelloSplit:"off"}
 // Wait for listener readiness without sending business data to the destination.
 for i:=0;i<40;i++{
  test:=&Client{Token:"accepted-token",TLSConfig:c.TLSConfig,DialTimeout:c.DialTimeout}
  probe,err:=test.dialQUICOnly(ctx,addr,target.Addr().String())
  if err==nil{_ = probe.Close();break}
  time.Sleep(20*time.Millisecond)
 }
 before:=accepted.Load()
 if conn,e:=c.openTunnel(ctx,addr,target.Addr().String());e==nil{_ = conn.Close();t.Fatal("wrong token unexpectedly succeeded")}
 if accepted.Load()!=before{t.Fatal("wrong token reached destination")}
 // Untrusted certificate must not trigger transport downgrade either.
 c.Token="accepted-token"
 c.TLSConfig=&tls.Config{RootCAs:x509.NewCertPool(),MinVersion:tls.VersionTLS13}
 if conn,e:=c.openTunnel(ctx,addr,target.Addr().String());e==nil{_ = conn.Close();t.Fatal("bad certificate unexpectedly succeeded")}
 if accepted.Load()!=before{t.Fatal("bad certificate reached destination")}
 cancel();select{case e:=<-done:if e!=nil{t.Fatal(e)};case <-time.After(3*time.Second):t.Fatal("shutdown timed out")}
}
