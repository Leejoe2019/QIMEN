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

// The QUIC proxy binds UDP only; no TCP control listener is started.
// The HTTPS endpoint is loopback-only and uses its own verified TLS certificate.
func TestQUICOnlySOCKSHTTPSWithoutTCP(t *testing.T) {
 body:=strings.Repeat("verified TLS content through QUIC SOCKS5\\n",8192)
 upstream:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Content-Type","text/plain")
  _,_ = io.WriteString(w,body)
 }))
 defer upstream.Close()
 pair,roots:=testCert(t)
 udp,err:=net.ListenPacket("udp","127.0.0.1:0")
 if err!=nil{t.Fatal(err)}
 addr:=udp.LocalAddr().String()
 _=udp.Close()
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 server:=&Server{UDPListen:addr,QUICUDPOnly:true,Token:"quic-only-test-token",
  TLSConfig:&tls.Config{Certificates:[]tls.Certificate{pair},MinVersion:tls.VersionTLS13}}
 done:=make(chan error,1)
 go func(){done<-server.Run(ctx)}()
 // Wait for the UDP-only listener by retrying an authenticated QUIC CONNECT.
 good:=&Client{Servers:[]string{addr},Token:"quic-only-test-token",
  TLSConfig:&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS13},
  TransportMode:"quic",DialTimeout:3*time.Second,ProbeInterval:time.Hour}
 var probe net.Conn
 for i:=0;i<30;i++{
  probe,err=good.dialQUICOnly(ctx,addr,strings.TrimPrefix(upstream.URL,"https://"))
  if err==nil { break }
  time.Sleep(25*time.Millisecond)
 }
 if err!=nil {t.Fatalf("QUIC-only service not ready: %v",err)}
 _=probe.Close()
 if tcp,err:=net.DialTimeout("tcp",addr,100*time.Millisecond);err==nil{
  _=tcp.Close();t.Fatal("unexpected TCP listener: QUIC-only test must not use TCP control")
 }
 socksAddr:=pickAddr(t)
 good.Listen=socksAddr
 clientDone:=make(chan error,1)
 go func(){clientDone<-good.Run(ctx)}()
 _=connectRetry(t,socksAddr).Close()
 proxyURL:=&url.URL{Scheme:"socks5",Host:socksAddr}
 upstreamRoots:=x509.NewCertPool()
 upstreamRoots.AddCert(upstream.Certificate())
 transport:=&http.Transport{Proxy:http.ProxyURL(proxyURL),
  TLSClientConfig:&tls.Config{RootCAs:upstreamRoots,MinVersion:tls.VersionTLS12}}
 defer transport.CloseIdleConnections()
 hc:=&http.Client{Transport:transport,Timeout:12*time.Second}
 resp,err:=hc.Get(upstream.URL)
 if err!=nil {t.Fatalf("HTTPS over UDP-only SOCKS5: %v",err)}
 got,e:=io.ReadAll(resp.Body)
 _=resp.Body.Close()
 if e!=nil{t.Fatal(e)}
 if resp.StatusCode!=200 || !bytes.Equal(got,[]byte(body)){
  t.Fatalf("incomplete HTTPS response: status=%d got=%d want=%d",resp.StatusCode,len(got),len(body))
 }
 badToken:=&Client{Token:"incorrect-token",TLSConfig:&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS13},DialTimeout:2*time.Second}
 if conn,err:=badToken.dialQUICOnly(ctx,addr,strings.TrimPrefix(upstream.URL,"https://"));err==nil{
  _=conn.Close();t.Fatal("wrong token accepted")
 }
 wrongRoots:=x509.NewCertPool()
 badCertificate:=&Client{Token:"quic-only-test-token",TLSConfig:&tls.Config{RootCAs:wrongRoots,MinVersion:tls.VersionTLS13},DialTimeout:2*time.Second}
 if conn,err:=badCertificate.dialQUICOnly(ctx,addr,strings.TrimPrefix(upstream.URL,"https://"));err==nil{
  _=conn.Close();t.Fatal("untrusted server certificate accepted")
 }
 insecure:=&Client{Token:"quic-only-test-token",TLSConfig:&tls.Config{InsecureSkipVerify:true,MinVersion:tls.VersionTLS13},DialTimeout:2*time.Second}
 if conn,err:=insecure.dialQUICOnly(ctx,addr,strings.TrimPrefix(upstream.URL,"https://"));err==nil{
  _=conn.Close();t.Fatal("insecure TLS client configuration accepted")
 }
 cancel()
 select{case e:=<-done:if e!=nil{t.Fatal(e)};case <-time.After(3*time.Second):t.Fatal("QUIC-only server did not shut down")}
 select{case e:=<-clientDone:if e!=nil{t.Fatal(e)};case <-time.After(3*time.Second):t.Fatal("SOCKS client did not shut down")}
}
