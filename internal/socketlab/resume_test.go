package socketlab

import (
 "context"
 "crypto/sha256"
 "crypto/x509"
 "encoding/json"
 "errors"
 "fmt"
 "testing"
 "time"
)

func resumeTestLab(t *testing.T,ttl time.Duration)(*ResumeLab,[16]byte,context.Context){
 t.Helper()
 ctx,cancel:=context.WithTimeout(context.Background(),6*time.Second);t.Cleanup(cancel)
 var token [16]byte;copy(token[:],[]byte("resume-test-token"))
 lab,e:=StartResumeLab(ctx,testSecureConfig(t),token,ttl);if e!=nil{t.Fatal(e)}
 t.Cleanup(lab.Close)
 return lab,token,ctx
}
func resumeTestPayload()[]byte{
 b:=make([]byte,64*1024)
 for i:=range b{b[i]=byte((i*31+7)%251)}
 return b
}
func resumeTestID()[16]byte{var id [16]byte;copy(id[:],[]byte("auto-resume-1"));return id}
func checkResumeScenario(t *testing.T,name string,faults []ResumeFault,retries int,wantSuccess bool,wantRetries int){
 t.Helper()
 lab,token,ctx:=resumeTestLab(t,650*time.Millisecond)
 lab.SetFaults(faults...)
 payload:=resumeTestPayload()
 m,e:=lab.Run(ctx,resumeTestID(),payload,token,retries,230*time.Millisecond)
 if (e==nil)!=wantSuccess{t.Fatalf("%s success=%v error=%v metrics=%+v",name,e==nil,e,m)}
 if m.Retries!=wantRetries{t.Fatalf("%s retries=%d want=%d",name,m.Retries,wantRetries)}
 if m.SentBytes>2*(len(payload)+len(payload)/FrameBytes*7){t.Fatalf("%s send budget exceeded: %d",name,m.SentBytes)}
 if wantSuccess{
  h:=fmt.Sprintf("%x",sha256.Sum256(payload))
  if !m.Success||m.CompleteBytes!=len(payload)||m.SHA256!=h||m.Deliveries!=1||m.RetainedBytes!=0{t.Fatalf("%s integrity: %+v",name,m)}
 }else if m.Deliveries!=0{t.Fatalf("%s failed but delivered: %+v",name,m)}
 raw,_:=json.Marshal(struct{Case string `json:"case"`;ResumeMetrics}{name,m})
 t.Logf("AUTO_RESUME_JSON %s",raw)
}
func TestAutomaticResumeSocketReal(t *testing.T){
 t.Run("no-failure",func(t *testing.T){checkResumeScenario(t,"no-failure",nil,2,true,0)})
 t.Run("quic-mid-stream-close",func(t *testing.T){checkResumeScenario(t,"quic-mid-stream-close",[]ResumeFault{{"quic",9,"close"}},2,true,1)})
 t.Run("two-consecutive-breakpoints",func(t *testing.T){checkResumeScenario(t,"two-consecutive-breakpoints",[]ResumeFault{{"quic",7,"close"},{"tcp",20,"close"}},2,true,2)})
 t.Run("ack-lost-timeout",func(t *testing.T){checkResumeScenario(t,"ack-lost-timeout",[]ResumeFault{{"quic",12,"timeout"}},2,true,1)})
 t.Run("backup-path-also-fails",func(t *testing.T){checkResumeScenario(t,"backup-path-also-fails",[]ResumeFault{{"quic",7,"close"},{"tcp",16,"close"},{"tcp",24,"close"}},2,false,2)})
 t.Run("no-resume-baseline",func(t *testing.T){checkResumeScenario(t,"no-resume-baseline",[]ResumeFault{{"quic",9,"close"}},0,false,0)})
}
func partialResumeState(t *testing.T,lab *ResumeLab,ctx context.Context,token [16]byte)([16]byte,[]byte){
 t.Helper()
 id:=resumeTestID();p:=resumeTestPayload()
 lab.SetFaults(ResumeFault{"quic",4,"close"})
 if _,e:=lab.Run(ctx,id,p,token,0,230*time.Millisecond);e==nil{t.Fatal("expected interrupted session")}
 count,held,delivered,_,_:=lab.Counters()
 if count!=1||held!=len(p)||delivered!=0{t.Fatalf("partial session not retained: sessions=%d bytes=%d delivered=%d",count,held,delivered)}
 return id,p
}
func TestAutomaticResumeRejectIdentityAndExpiredState(t *testing.T){
 t.Run("wrong-token",func(t *testing.T){
  l,k,ctx:=resumeTestLab(t,500*time.Millisecond);id,p:=partialResumeState(t,l,ctx,k)
  k[0]^=0x40
  if e:=l.Probe(ctx,id,sha256.Sum256(p),uint32(len(p)),k);e==nil{t.Fatal("wrong token accepted")}
  _,_,delivered,_,_:=l.Counters();if delivered!=0{t.Fatal("unauthorized data delivered")}
 })
 t.Run("wrong-session",func(t *testing.T){
  l,k,ctx:=resumeTestLab(t,500*time.Millisecond);id,p:=partialResumeState(t,l,ctx,k)
  id[0]^=0x40
  if e:=l.Probe(ctx,id,sha256.Sum256(p),uint32(len(p)),k);!errors.Is(e,ErrResumeExpired){t.Fatalf("foreign session resumed: %v",e)}
 })
 t.Run("wrong-digest",func(t *testing.T){
  l,k,ctx:=resumeTestLab(t,500*time.Millisecond);id,p:=partialResumeState(t,l,ctx,k)
  h:=sha256.Sum256(p);h[0]^=0x10
  if e:=l.Probe(ctx,id,h,uint32(len(p)),k);!errors.Is(e,ErrResumeSecurity){t.Fatalf("digest mismatch allowed: %v",e)}
 })
 t.Run("expired-state",func(t *testing.T){
  l,k,ctx:=resumeTestLab(t,85*time.Millisecond);id,p:=partialResumeState(t,l,ctx,k)
  time.Sleep(110*time.Millisecond)
  if e:=l.Probe(ctx,id,sha256.Sum256(p),uint32(len(p)),k);!errors.Is(e,ErrResumeExpired){t.Fatalf("expired state resumed: %v",e)}
  n,bytes,delivered,_,_:=l.Counters();if n!=0||bytes!=0||delivered!=0{t.Fatalf("expired state not cleaned: %d %d %d",n,bytes,delivered)}
 })
 for _,action:=range []string{"bad-offset","corrupt-ack"}{
  t.Run(action,func(t *testing.T){
   l,k,ctx:=resumeTestLab(t,500*time.Millisecond)
   l.SetFaults(ResumeFault{"quic",3,action})
   m,e:=l.Run(ctx,resumeTestID(),resumeTestPayload(),k,2,230*time.Millisecond)
   if !errors.Is(e,ErrResumeSecurity)||m.Retries!=0{t.Fatalf("ACK forgery downgraded: %v %+v",e,m)}
   _,_,delivered,_,_:=l.Counters();if delivered!=0{t.Fatal("invalid ACK delivered")}
  })
 }
}
func TestAutomaticResumeCapsDeliveryOnceAndGC(t *testing.T){
 l,k,ctx:=resumeTestLab(t,75*time.Millisecond)
 owner:=sha256.Sum256(k[:]);digest:=sha256.Sum256([]byte("capacity"))
 for i:=0;i<maxResumeSessions;i++{
  var id [16]byte;id[0]=byte(i+1)
  if _,e:=l.start("quic",id,digest,MaxPayloadBytes,k);e!=nil{t.Fatal(e)}
 }
 var extra [16]byte;extra[0]=120
 if _,e:=l.start("quic",extra,digest,MaxPayloadBytes,k);!errors.Is(e,ErrResumeExpired){t.Fatal("state memory limit not enforced")}
 n,held,_,_,_:=l.Counters()
 if n!=maxResumeSessions||held!=maxResumeSessions*MaxPayloadBytes{t.Fatalf("invalid retention cap %d %d",n,held)}
 time.Sleep(110*time.Millisecond)
 n,held,_,_,_=l.Counters();if n!=0||held!=0{t.Fatalf("expired memory not reclaimed %d %d",n,held)}
 p:=resumeTestPayload();id:=resumeTestID()
 m,e:=l.Run(ctx,id,p,k,2,230*time.Millisecond)
 if e!=nil||!m.Success||m.Deliveries!=1{t.Fatalf("initial delivery: %v %+v",e,m)}
 // A completion tombstone must never commit a second logical delivery.
 _,_ =l.Run(ctx,id,p,k,0,230*time.Millisecond)
 _,held,delivered,_,_:=l.Counters();if held!=0||delivered!=1{t.Fatalf("duplicate delivery or leaked memory %d %d",held,delivered)}
 _=owner // identities are hashed and checked in the server session state
}

func TestAutomaticResumeCertificateVerificationFailClosed(t *testing.T){
 t.Run("untrusted-server-certificate",func(t *testing.T){
  lab,token,ctx:=resumeTestLab(t,500*time.Millisecond)
  lab.tls=lab.tls.Clone()
  lab.tls.RootCAs=x509.NewCertPool()
  m,e:=lab.Run(ctx,resumeTestID(),resumeTestPayload(),token,2,200*time.Millisecond)
  if !errors.Is(e,ErrResumeSecurity)||m.Retries!=0{
   t.Fatalf("bad server certificate caused insecure fallback: err=%v metrics=%+v",e,m)
  }
  sessions,retained,delivered,_,_:=lab.Counters()
  if sessions!=0||retained!=0||delivered!=0{t.Fatal("untrusted TLS session was admitted")}
 })
 t.Run("verification-disabled",func(t *testing.T){
  lab,token,ctx:=resumeTestLab(t,500*time.Millisecond)
  lab.tls=lab.tls.Clone()
  lab.tls.InsecureSkipVerify=true
  m,e:=lab.Run(ctx,resumeTestID(),resumeTestPayload(),token,2,200*time.Millisecond)
  if !errors.Is(e,ErrResumeSecurity)||m.Retries!=0{
   t.Fatalf("disabled TLS verification was accepted: %v %+v",e,m)
  }
 })
}
