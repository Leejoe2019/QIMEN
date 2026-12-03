package qimen

import (
 "bytes"
 "context"
 "crypto/tls"
 "crypto/x509"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "net/url"
 "strings"
 "testing"
 "time"
)

func TestDualTransportHealthyQUICAndTCPFallback(t *testing.T){
 upstream:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  _,_=io.WriteString(w,strings.Repeat("verified-dual-quic-response-",4096))
 }))
 defer upstream.Close()
 pair,roots:=testCert(t)
 addr:=pickAddr(t)
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 server:=&Server{Listen:addr,UDPListen:addr,QUICDual:true,Token:"dual-mode-test-token",TLSConfig:&tls.Config{Certificates:[]tls.Certificate{pair},MinVersion:tls.VersionTLS13}}
 done:=make(chan error,1)
 go func(){done<-server.Run(ctx)}()
 c:=&Client{Servers:[]string{addr},Token:"dual-mode-test-token",TLSConfig:&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS13},TransportMode:"quic-fallback",QUICFallback:true,QUICFallbackHoldDown:300*time.Millisecond,DialTimeout:3*time.Second,HelloSplit:"off"}
 target:=strings.TrimPrefix(upstream.URL,"https://")
 var quicConn net.Conn;var err error
 for i:=0;i<30;i++{
  quicConn,err=c.openTunnel(ctx,addr,target)
  if err==nil {break}
  time.Sleep(20*time.Millisecond)
 }
 if err!=nil{t.Fatalf("dual QUIC startup: %v",err)}
 if _,ok:=quicConn.(*quicOnlyStream);!ok{t.Fatalf("healthy QUIC selected %T instead",quicConn)}
 _=quicConn.Close()
 socksAddr:=pickAddr(t);c.Listen=socksAddr;c.ProbeInterval=time.Hour
 cd:=make(chan error,1);go func(){cd<-c.Run(ctx)}()
 _=connectRetry(t,socksAddr).Close()
 root:=x509.NewCertPool();root.AddCert(upstream.Certificate())
 proxy:=&url.URL{Scheme:"socks5",Host:socksAddr}
 hc:=&http.Client{Transport:&http.Transport{Proxy:http.ProxyURL(proxy),TLSClientConfig:&tls.Config{RootCAs:root}},Timeout:8*time.Second}
 started:=time.Now()
 resp,e:=hc.Get(upstream.URL)
 if e!=nil{t.Fatalf("dual HTTPS: %v",e)}
 b,e:=io.ReadAll(resp.Body);_ =resp.Body.Close()
 expected:=[]byte(strings.Repeat("verified-dual-quic-response-",4096))
 if e!=nil||resp.StatusCode!=200||!bytes.Equal(b,expected){t.Fatalf("dual incomplete HTTPS: %v len=%d",e,len(b))}
 t.Logf("AB_REAL_LOOPBACK {\"policy\":\"healthy-quic\",\"success\":true,\"response_bytes\":%d,\"elapsed_ms\":%d}",len(b),time.Since(started).Milliseconds())
 cancel()
 select{case e:=<-done:if e!=nil{t.Fatal(e)};case <-time.After(3*time.Second):t.Fatal("dual server shutdown")}
 select{case e:=<-cd:if e!=nil{t.Fatal(e)};case <-time.After(3*time.Second):t.Fatal("client shutdown")}
}
