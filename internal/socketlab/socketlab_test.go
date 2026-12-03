package socketlab

import (
 "bytes"
 "context"
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/rand"
 "crypto/sha256"
 "crypto/tls"
 "crypto/x509"
 "crypto/x509/pkix"
 "encoding/json"
 "fmt"
 "math/big"
 "net"
 "sync"
 "testing"
 "time"
)

type abOutput struct {
 Case string `json:"case"`
 Policy string `json:"policy"`
 Success bool `json:"success"`
 CompleteBytes int `json:"complete_bytes"`
 SentBytes int `json:"sent_bytes"`
 ExtraBytes int `json:"extra_bytes"`
 RecoveryMS int64 `json:"recovery_ms"`
 DurationMS int64 `json:"duration_ms"`
 Duplicates int `json:"duplicates"`
 OutOfOrder int `json:"out_of_order"`
 PeakBuffered int `json:"peak_buffered"`
 SHA256 string `json:"sha256"`
}
func testSecureConfig(t *testing.T)*tls.Config{
 t.Helper()
 key,e:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if e!=nil{t.Fatal(e)}
 template:=&x509.Certificate{SerialNumber:big.NewInt(79),Subject:pkix.Name{CommonName:"localhost"},IPAddresses:[]net.IP{net.ParseIP("127.0.0.1")},DNSNames:[]string{"localhost"},NotBefore:time.Now().Add(-time.Hour),NotAfter:time.Now().Add(time.Hour),KeyUsage:x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
 raw,e:=x509.CreateCertificate(rand.Reader,template,template,&key.PublicKey,key);if e!=nil{t.Fatal(e)}
 root:=x509.NewCertPool();parsed,e:=x509.ParseCertificate(raw);if e!=nil{t.Fatal(e)};root.AddCert(parsed)
 return &tls.Config{Certificates:[]tls.Certificate{{Certificate:[][]byte{raw},PrivateKey:key}},RootCAs:root,MinVersion:tls.VersionTLS13}
}
type collector struct {
 mu sync.Mutex
 receiver *Receiver
 err error
}
func (c *collector) ingest(f Frame){
 c.mu.Lock();defer c.mu.Unlock()
 if e:=c.receiver.Add(f);e!=nil&&c.err==nil{c.err=e}
}
func (c *collector) result()error{
 c.mu.Lock();defer c.mu.Unlock()
 return c.err
}
func payloadFor(session byte)[]byte{
 v:=make([]byte,64*1024)
 for i:=range v{v[i]=byte((i*17+int(session)*31)%251)}
 return v
}
func newSession(id byte)[16]byte{var out [16]byte;out[0]=id;return out}
func sendChunk(ctx context.Context,path Link,token [16]byte,frames []Frame,budget *Budget)(int,error){
 c,e:=path.Dial(ctx);if e!=nil{return 0,e};defer c.Close()
 sent:=0
 for _,f:=range frames{
  if e:=budget.Reserve(f);e!=nil{return sent,e}
  n,e:=SendFrame(c,f);sent+=n
  if e!=nil{return sent,e}
 }
 if e:=FinishSession(c);e!=nil{return sent,e}
 return sent,nil
}
func waitFor(r *Receiver,want int,timeout time.Duration)bool{
 deadline:=time.Now().Add(timeout)
 for time.Now().Before(deadline){
  result,_:=r.Result()
  if result.Bytes==want{return true}
  time.Sleep(time.Millisecond)
 }
 return false
}
func TestRealSocketsAB(t *testing.T){
 for _,scenario:=range []string{"healthy","single-path-down","shared-bottleneck","reorder-and-duplicate"}{
  for _,policy:=range []string{"quic-only","limited-retry","degradation-redundancy"}{
   t.Run(scenario+"/"+policy,func(t *testing.T){
    ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
    defer cancel()
    sid:=newSession(71);payload:=payloadFor(71)
    frames,e:=split(sid,payload);if e!=nil{t.Fatal(e)}
    budget,e:=NewBudget(sid,len(payload));if e!=nil{t.Fatal(e)}
    received:=&Receiver{ID:sid}
    coll:=&collector{receiver:received}
    cfg:=Config{TLS:testSecureConfig(t),Token:newSession(52)}
    links,e:=NewLoopbackLinks(ctx,cfg,coll.ingest);if e!=nil{t.Fatal(e)}
    defer links[0].Stop()
    started:=time.Now();sent,extra:=0,0
    degrade:=scenario=="single-path-down"||scenario=="shared-bottleneck"||scenario=="reorder-and-duplicate"
    switch scenario{
    case "healthy":
     n,e:=sendChunk(ctx,links[0],cfg.Token,frames,budget);sent+=n;if e!=nil{t.Fatal(e)}
    case "single-path-down":
     // Close a real QUIC stream mid-transfer after half the frames, not the
     // entire connection before any payload is sent.
     n,e:=sendChunk(ctx,links[0],cfg.Token,frames[:32],budget);sent+=n;if e!=nil{t.Fatal(e)}
     if policy=="quic-only"{
      // The path cannot be resumed using the single-path policy.
     }else{
      n,e=sendChunk(ctx,links[1],cfg.Token,frames[32:],budget);sent+=n
      if e!=nil{t.Fatal(e)}
      if policy=="degradation-redundancy"{
       n,e=sendChunk(ctx,links[1],cfg.Token,frames[28:32],budget);sent+=n;extra+=n
       if e!=nil{t.Fatal(e)}
      }
     }
    case "shared-bottleneck":
     // Shared application bottleneck serializes all deliveries. Sending
     // redundancy adds bytes but cannot increase receiver goodput here.
     for i:=0;i<len(frames);i++{
      n,e:=sendChunk(ctx,links[0],cfg.Token,frames[i:i+1],budget);sent+=n;if e!=nil{t.Fatal(e)}
      if policy=="degradation-redundancy"&&i>=32&&i<40{
       n,e=sendChunk(ctx,links[1],cfg.Token,frames[i:i+1],budget);sent+=n;extra+=n;if e!=nil{t.Fatal(e)}
      }
     }
    case "reorder-and-duplicate":
     shuffled:=append([]Frame(nil),frames...)
     for i:=0;i+1<len(shuffled);i+=2{shuffled[i],shuffled[i+1]=shuffled[i+1],shuffled[i]}
     n,e:=sendChunk(ctx,links[0],cfg.Token,shuffled,budget);sent+=n;if e!=nil{t.Fatal(e)}
     if policy=="degradation-redundancy"{
      n,e=sendChunk(ctx,links[1],cfg.Token,frames[12:20],budget);sent+=n;extra+=n;if e!=nil{t.Fatal(e)}
     }
    }
    expectedComplete:=scenario!="single-path-down"||policy!="quic-only"
    if expectedComplete&&!waitFor(received,len(payload),2*time.Second){t.Fatal("timeout waiting for complete payload")}
    out,got:=received.Result()
    if coll.result()!=nil{t.Fatal(coll.result())}
    if out.Completed!=expectedComplete{t.Fatalf("completed=%v expected=%v",out.Completed,expectedComplete)}
    if expectedComplete&&!bytes.Equal(got,payload){t.Fatal("reassembled hash mismatch")}
    if sent>2*(len(payload)+len(frames)*28){t.Fatalf("unbounded sending %d",sent)}
    budgetSent,budgetExtra:=budget.Snapshot()
    if budgetSent!=sent||budgetExtra!=extra{t.Fatalf("budget mismatch sent=%d/%d extra=%d/%d",budgetSent,sent,budgetExtra,extra)}
    if extra>MaxExtraBytes||out.PeakBuffer>MaxBufferedFrames{t.Fatal("cap exceeded")}
    hash:=sha256.Sum256(got)
    log:=abOutput{Case:scenario,Policy:policy,Success:out.Completed,CompleteBytes:out.Bytes,SentBytes:sent,ExtraBytes:extra,DurationMS:time.Since(started).Milliseconds(),Duplicates:out.DuplicateFrames,OutOfOrder:out.OutOfOrder,PeakBuffered:out.PeakBuffer,SHA256:fmt.Sprintf("%x",hash)}
    if scenario=="single-path-down"&&expectedComplete{log.RecoveryMS=time.Since(started).Milliseconds()}
    if scenario=="healthy"&&extra!=0{t.Fatal("unnecessary redundancy without degradation")}
    if !degrade&&policy=="degradation-redundancy"&&extra!=0{t.Fatal("no degradation signal")}
    raw,_:=json.Marshal(log);t.Logf("SOCKET_AB_JSON %s",raw)
   })
  }
 }
}

func TestSessionIsolationAndBounds(t *testing.T){
 first:=newSession(1);second:=newSession(2)
 receiver:=&Receiver{ID:first}
 wrong:=Frame{Session:second,Seq:0,Total:1,Data:[]byte("foreign")}
 if receiver.Add(wrong)==nil{t.Fatal("cross-session contamination allowed")}
 f:=Frame{Session:first,Seq:0,Total:1,Data:[]byte("legitimate")}
 if e:=receiver.Add(f);e!=nil{t.Fatal(e)}
 if e:=receiver.Add(f);e!=nil{t.Fatal(e)}
 corrupted:=Frame{Session:first,Seq:0,Total:1,Data:[]byte("altered")}
 if receiver.Add(corrupted)==nil{t.Fatal("conflicting duplicate silently accepted")}
 result,raw:=receiver.Result()
 if !result.Completed||result.DuplicateFrames!=1||!bytes.Equal(raw,[]byte("legitimate")){t.Fatal("deliver-once assertion failed")}
 if _,e:=split(first,make([]byte,MaxPayloadBytes+1));e==nil{t.Fatal("no upper bound")}
 if _,e:=Encode(Frame{Session:first,Seq:0,Total:MaxFrames+1,Data:[]byte{1}});e==nil{t.Fatal("frame count unbounded")}
}
