package socketlab

import (
 "bytes"
 "context"
 "crypto/sha256"
 "crypto/rand"
 "crypto/tls"
 "crypto/x509"
 "encoding/binary"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "net/url"
 "sync/atomic"
 "testing"
 "time"
)
func newLoopbackHTTPClient(t *testing.T,lab *StreamLab,cert *x509.Certificate)*http.Client{
 t.Helper()
 pool:=x509.NewCertPool();pool.AddCert(cert)
 tr:=&http.Transport{
  Proxy:http.ProxyURL(&url.URL{Scheme:"socks5",Host:lab.SOCKSAddr()}),
  TLSClientConfig:&tls.Config{RootCAs:pool,MinVersion:tls.VersionTLS12},
  DisableKeepAlives:true,
  ForceAttemptHTTP2:false,
 }
 t.Cleanup(tr.CloseIdleConnections)
 return &http.Client{Transport:tr,Timeout:5*time.Second}
}
func TestLoopbackSOCKS5HTTPSFullDuplexResume(t *testing.T){
 cases:=[]struct{name,method,faultDir string; faultAt uint64; stopTCP bool; wantSuccess bool}{
  {"get-healthy","GET","",0,false,true},
  {"post-healthy","POST","",0,false,true},
  {"get-quic-downstream-break","GET","down",32768,false,true},
  {"get-downstream-ack-lost","GET","ack-down",32768,false,true},
  {"post-quic-upstream-break","POST","up",16384,false,true},
  {"get-both-paths-fail","GET","down",32768,true,false},
 }
 for _,tc:=range cases{t.Run(tc.name,func(t *testing.T){
  ctx,cancel:=context.WithTimeout(context.Background(),7*time.Second);defer cancel()
  var requests,posts atomic.Int64
  requestBody:=bytes.Repeat([]byte("post-body-data-"),6000)
  responseBody:=bytes.Repeat([]byte("get-response-data-"),6000)
  server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   requests.Add(1)
   if r.Method=="POST"{
    posts.Add(1)
    body,e:=io.ReadAll(io.LimitReader(r.Body,int64(len(requestBody))+1))
    if e!=nil||!bytes.Equal(body,requestBody){http.Error(w,"upload mismatch",400);return}
    w.Header().Set("Content-Length",fmt.Sprint(len(responseBody)))
    _,_=w.Write(responseBody);return
   }
   if r.Method!="GET"{http.Error(w,"method",405);return}
   w.Header().Set("Content-Length",fmt.Sprint(len(responseBody)))
   _,_=w.Write(responseBody)
  }))
  defer server.Close()
  lab,e:=NewStreamLab(ctx,testSecureConfig(t),newSession(22),1500*time.Millisecond)
  if e!=nil{t.Fatal(e)}
  defer lab.Close()
  if tc.faultDir!=""{lab.SetFaults(StreamFault{Direction:tc.faultDir,OnPath:"quic",At:tc.faultAt})}
  if tc.stopTCP{lab.StopTCP()}
  client:=newLoopbackHTTPClient(t,lab,server.Certificate())
  start:=time.Now()
  var req *http.Request
  if tc.method=="POST"{req,e=http.NewRequest("POST",server.URL,bytes.NewReader(requestBody))}else{req,e=http.NewRequest("GET",server.URL,nil)}
  if e!=nil{t.Fatal(e)}
  resp,err:=client.Do(req)
  var body []byte
  if err==nil{
   body,err=io.ReadAll(resp.Body);_ =resp.Body.Close()
   if err==nil&&resp.StatusCode!=200{err=fmt.Errorf("status %d",resp.StatusCode)}
  }else if resp!=nil{_ =resp.Body.Close()}
  if (err==nil)!=tc.wantSuccess{t.Fatalf("HTTPS success=%v want=%v err=%v bodyLen=%d",err==nil,tc.wantSuccess,err,len(body))}
  if tc.wantSuccess&&!bytes.Equal(body,responseBody){t.Fatalf("incomplete HTTPS response len=%d expected=%d",len(body),len(responseBody))}
  snap:=lab.Snapshot()
  if snap.SOCKSAccepts!=1||snap.TargetDials!=1{t.Fatalf("connection not retained: %+v",snap)}
  if requests.Load()!=1{t.Fatalf("HTTP request replay or omission: requests=%d",requests.Load())}
  if tc.method=="POST"&&posts.Load()!=1{t.Fatalf("POST delivered %d times",posts.Load())}
  events:=lab.Events();resumes:=0
  for _,ev:=range events{if ev.Name=="resume"&&ev.Path=="tcp"{resumes++}}
  if tc.faultDir!=""&&snap.Faults!=1{t.Fatalf("fault injection not triggered: %+v",snap)}
  if tc.wantSuccess&&tc.faultDir!=""&&resumes!=1{t.Fatalf("real TCP resume not selected: %+v",events)}
  if tc.faultDir=="ack-down"&&snap.DuplicateBytes==0{t.Fatal("lost downstream ACK did not exercise duplicate suppression")}
  if tc.stopTCP&&resumes!=0{t.Fatalf("backup should fail, got %d resume",resumes)}
  hash:=sha256.Sum256(body)
  metric:=struct{
   Case string `json:"case"`
   Success bool `json:"success"`
   SOCKSAccepts int64 `json:"socks_accepts"`
   TargetDials int64 `json:"target_dials"`
   Requests int64 `json:"http_requests"`
   POSTs int64 `json:"post_requests"`
   ResponseBytes int `json:"response_bytes"`
   SHA256 string `json:"sha256"`
   Faults int `json:"faults"`
   DuplicateBytes uint64 `json:"duplicate_bytes"`
   Resumes int `json:"resumes"`
   ElapsedMS int64 `json:"elapsed_ms"`
  }{tc.name,err==nil,snap.SOCKSAccepts,snap.TargetDials,requests.Load(),posts.Load(),len(body),hex.EncodeToString(hash[:]),snap.Faults,snap.DuplicateBytes,resumes,time.Since(start).Milliseconds()}
  raw,_:=json.Marshal(metric);t.Logf("SOCKS_STREAM_JSON %s",raw)
  for _,ev:=range events{raw,_=json.Marshal(ev);t.Logf("SOCKS_PATH_JSON %s",raw)}
 })}
}
func TestLoopbackSOCKS5HalfClose(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),6*time.Second);defer cancel()
 ln,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer ln.Close()
 var targets atomic.Int64
 go func(){
  c,e:=ln.Accept();if e!=nil{return};defer c.Close();targets.Add(1)
  b,e:=io.ReadAll(io.LimitReader(c,65536));if e!=nil{return}
  if !bytes.Equal(b,[]byte("half-close")){return}
  _,_=c.Write([]byte("reply-after-fin"))
  if x,ok:=c.(*net.TCPConn);ok{_ =x.CloseWrite()}
 }()
 lab,e:=NewStreamLab(ctx,testSecureConfig(t),newSession(21),time.Second);if e!=nil{t.Fatal(e)};defer lab.Close()
 c,e:=net.DialTimeout("tcp",lab.SOCKSAddr(),time.Second);if e!=nil{t.Fatal(e)};defer c.Close()
 _=c.SetDeadline(time.Now().Add(4*time.Second))
 if _,e=c.Write([]byte{5,1,0});e!=nil{t.Fatal(e)}
 var hello [2]byte;if _,e=io.ReadFull(c,hello[:]);e!=nil||hello!=[2]byte{5,0}{t.Fatalf("SOCKS method: %v %v",hello,e)}
 addr:=ln.Addr().(*net.TCPAddr)
 req:=[]byte{5,1,0,1,127,0,0,1,0,0};binary.BigEndian.PutUint16(req[8:],uint16(addr.Port))
 if _,e=c.Write(req);e!=nil{t.Fatal(e)}
 var reply [10]byte;if _,e=io.ReadFull(c,reply[:]);e!=nil||reply[1]!=0{t.Fatalf("connect reply %v err %v",reply,e)}
 if _,e=c.Write([]byte("half-close"));e!=nil{t.Fatal(e)}
 if e=c.(*net.TCPConn).CloseWrite();e!=nil{t.Fatal(e)}
 b,e:=io.ReadAll(c)
 if e!=nil||!bytes.Equal(b,[]byte("reply-after-fin")){t.Fatalf("half-close response %q, %v",b,e)}
 if targets.Load()!=1||lab.Snapshot().TargetDials!=1{t.Fatal("target reconnected on FIN")}
 t.Logf("SOCKS_HALF_CLOSE_JSON {\"delivered\":true,\"targets\":%d,\"reply\":%q}",targets.Load(),b)
}
func TestLoopbackSOCKS5IsolationNoRemoteTarget(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second);defer cancel()
 l,e:=NewStreamLab(ctx,testSecureConfig(t),newSession(24),100*time.Millisecond)
 if e!=nil{t.Fatal(e)};defer l.Close()
 p:=streamProof(l.token,newSession(19),"example.com:443")
 if _,e=l.session(newSession(19),"example.com:443",p,"quic");e==nil{t.Fatal("nonloopback target admitted")}
 if _,e=l.session(newSession(19),"127.0.0.1:443",p,"tcp");e==nil{t.Fatal("orphan TCP session permitted")}
 if l.Snapshot().TargetDials!=0{t.Fatal("attempted forbidden dial")}
}

func TestLoopbackSOCKS5ResumeStateIdentityAndExpiry(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 target,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer target.Close()
 var accepted atomic.Int64
 go func(){for{
  c,e:=target.Accept();if e!=nil{return};accepted.Add(1)
  go func(){defer c.Close();_,_=io.Copy(io.Discard,c)}()
 }}()
 lab,e:=NewStreamLab(ctx,testSecureConfig(t),newSession(35),110*time.Millisecond)
 if e!=nil{t.Fatal(e)};defer lab.Close()
 id:=newSession(70);addr:=target.Addr().String()
 hop,e:=lab.connectHop(ctx,"quic",id,addr);if e!=nil{t.Fatal(e)}
 hop.Close()
 deadline:=time.Now().Add(time.Second)
 for {
  lab.mu.Lock();s:=lab.sessions[id];lab.mu.Unlock()
  if s==nil{t.Fatal("session disappeared before expiry")}
  s.mu.Lock();active:=s.active;s.mu.Unlock()
  if !active{break}
  if time.Now().After(deadline){t.Fatal("closed QUIC stream remains active")}
  time.Sleep(time.Millisecond)
 }
 // A valid token is not sufficient to hijack an existing ID for a new
 // target address; a TCP resume must be bound to the original destination.
 _,e=lab.connectHop(ctx,"tcp",id,"127.0.0.1:1")
 if e==nil{t.Fatal("existing session retargeted")}
 if accepted.Load()!=1||lab.Snapshot().TargetDials!=1{t.Fatal("second target unexpectedly connected")}
 // A distinct session ID must never be created by the backup TCP port.
 _,e=lab.connectHop(ctx,"tcp",newSession(71),addr)
 if e==nil{t.Fatal("backup transport created an unauthorized new session")}
 time.Sleep(155*time.Millisecond)
 if lab.Snapshot().Remaining!=0{t.Fatal("expired retained target was not released")}
 _,e=lab.connectHop(ctx,"tcp",id,addr)
 if e==nil{t.Fatal("expired stream successfully resumed")}
 if accepted.Load()!=1{t.Fatal("new target connection after expiration")}
 t.Logf("SOCKS_SECURITY_JSON {\"case\":\"session-destination-and-expiry\",\"rejected\":true,\"target_dials\":%d}",accepted.Load())
}
func TestLoopbackSOCKS5RelayCertificateFailure(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second);defer cancel()
 lab,e:=NewStreamLab(ctx,testSecureConfig(t),newSession(36),time.Second)
 if e!=nil{t.Fatal(e)};defer lab.Close()
 lab.tls=lab.tls.Clone();lab.tls.RootCAs=x509.NewCertPool()
 _,e=lab.connectHop(ctx,"quic",newSession(72),"127.0.0.1:443")
 if e==nil{t.Fatal("untrusted relay cert accepted")}
 if snap:=lab.Snapshot();snap.TargetDials!=0{t.Fatalf("untrusted TLS opened target: %+v",snap)}
 lab.tls.InsecureSkipVerify=true
 _,e=lab.connectHop(ctx,"quic",newSession(73),"127.0.0.1:443")
 if e==nil{t.Fatal("disabled certificate verification accepted")}
 t.Logf("SOCKS_SECURITY_JSON {\"case\":\"relay-cert-fail-closed\",\"rejected\":true}")
}
func TestLoopbackSOCKS5BadProofRejectsBeforeTargetDial(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second);defer cancel()
 lab,e:=NewStreamLab(ctx,testSecureConfig(t),newSession(37),time.Second)
 if e!=nil{t.Fatal(e)};defer lab.Close()
 clientCfg:=lab.tls.Clone();clientCfg.Certificates=nil
 c,e:=tls.DialWithDialer(&net.Dialer{Timeout:time.Second},"tcp",lab.tcp.Addr().String(),clientCfg)
 if e!=nil{t.Fatal(e)};defer c.Close();_ =c.SetDeadline(time.Now().Add(500*time.Millisecond))
 id:=newSession(77);dest:="127.0.0.1:443"
 hello:=make([]byte,19+len(dest)+32);hello[0]=1
 copy(hello[1:17],id[:]);binary.BigEndian.PutUint16(hello[17:19],uint16(len(dest)));copy(hello[19:],dest)
 var badProof [32]byte;_,_=rand.Read(badProof[:]);copy(hello[19+len(dest):],badProof[:])
 if e=writeFull(c,hello);e!=nil{t.Fatal(e)}
 var reply [1]byte
 if _,e=io.ReadFull(c,reply[:]);e==nil{t.Fatal("invalid proof accepted")}
 if lab.Snapshot().TargetDials!=0{t.Fatal("bad proof reached target")}
 t.Logf("SOCKS_SECURITY_JSON {\"case\":\"bad-HMAC-proof\",\"rejected\":true}")
}
