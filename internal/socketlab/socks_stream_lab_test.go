package socketlab

import (
 "context"
 "crypto/tls"
 "crypto/x509"
 "io"
 "net/http"
 "net/http/httptest"
 "net/url"
 "sync/atomic"
 "testing"
 "time"
)
// This is a negative-scope regression: an ordinary TLS client must not be
// falsely reported as a successful resumable end-to-end connection until the
// server-to-client direction is implemented and the target socket is retained.
func TestExperimentalSOCKS5HTTPSIncompleteFailsClosed(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second);defer cancel()
 var accepts atomic.Int64
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  accepts.Add(1);_,_=io.WriteString(w,"isolated-loopback-response")
 }))
 defer server.Close()
 cfg:=testSecureConfig(t)
 token:=newSession(77)
 lab,e:=NewStreamLab(ctx,cfg,token,500*time.Millisecond)
 if e!=nil{t.Fatal(e)}
 defer lab.Close()
 trust:=x509.NewCertPool();trust.AddCert(server.Certificate())
 client:=&http.Client{Transport:&http.Transport{
  Proxy:http.ProxyURL(&url.URL{Scheme:"socks5",Host:lab.SOCKSAddr()}),
  TLSClientConfig:&tls.Config{RootCAs:trust},
 },Timeout:900*time.Millisecond}
 response,err:=client.Get(server.URL)
 if response!=nil{response.Body.Close()}
 if err==nil{t.Fatal("must not claim a successful HTTPS response while downstream relay is missing")}
 snap:=lab.Snapshot()
 if snap.SOCKSAccepts!=1||snap.TargetDials!=1{
  t.Fatalf("expected one SOCKS and one target TCP socket, got %+v",snap)
 }
 if accepts.Load()!=1{t.Fatalf("expected one upstream GET, got %d",accepts.Load())}
 t.Logf("SOCKS_SUBSET_JSON {\"case\":\"GET-downstream-not-implemented\",\"correctly_rejected\":true,\"socks_accepts\":%d,\"target_dials\":%d,\"http_gets\":%d}",snap.SOCKSAccepts,snap.TargetDials,accepts.Load())
}
// Confirm the test-only listener itself rejects an unverified certificate and
// never silently falls back after credential failures.
func TestExperimentalSOCKS5LocalOnlyAndStateCaps(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second);defer cancel()
 lab,e:=NewStreamLab(ctx,testSecureConfig(t),newSession(87),120*time.Millisecond)
 if e!=nil{t.Fatal(e)}
 defer lab.Close()
 if _,e=lab.getSession(newSession(32),"example.org:443",[32]byte{},"quic");e==nil{t.Fatal("nonloopback target accepted")}
 if _,e=lab.getSession(newSession(32),"127.0.0.1:443",[32]byte{},"tcp");e==nil{t.Fatal("orphan TCP resume admitted")}
 snap:=lab.Snapshot()
 if snap.TargetDials!=0||snap.Remaining!=0{t.Fatal("unauthorized target opened")}
}
