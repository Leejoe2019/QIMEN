package socketlab

import (
 "context"
 "crypto/hmac"
 "crypto/sha256"
 "crypto/x509"
 "crypto/tls"
 "encoding/binary"
 "errors"
 "fmt"
 "io"
 "net"
 "sync"
 "time"

 quic "github.com/quic-go/quic-go"
)

const resumeALPN="qimen-socketlab-resume-v1"
const maxResumeSessions=8
const maxResumeRetries=2
const helloLen=69
const ackLen=89
var ErrResumeSecurity=errors.New("resume authentication or ACK validation failure")
var ErrResumeExpired=errors.New("resume state expired or missing")
var ErrResumeExhausted=errors.New("resume retry limit exceeded")

type ResumeFault struct { Path string; After int; Action string }
type ResumeMetrics struct {
 Success bool `json:"success"`
 CompleteBytes int `json:"complete_bytes"`
 SHA256 string `json:"sha256"`
 SentBytes int `json:"sent_bytes"`
 ExtraBytes int `json:"extra_bytes"`
 Retries int `json:"retries"`
 RecoveryMS int64 `json:"recovery_ms"`
 DurationMS int64 `json:"duration_ms"`
 Deliveries int `json:"deliveries"`
 RetainedBytes int `json:"retained_bytes"`
 ActiveSessions int `json:"active_sessions"`
 Duplicates int `json:"duplicates"`
 Faults int `json:"faults"`
}
type resumeState struct {
 id [16]byte; digest [32]byte; owner [32]byte
 length uint32; next uint32; frames [][]byte
 last time.Time; delivered bool; duplicates int
}
type ResumeLab struct {
 ctx context.Context; cancel context.CancelFunc
 token [16]byte; tls *tls.Config; ttl time.Duration
 tcp net.Listener; udp *quic.Listener
 mu sync.Mutex; states map[[16]byte]*resumeState
 retained int; delivered int; duplicates int
 seen int; faults []ResumeFault; triggered int
 once sync.Once
}
func StartResumeLab(parent context.Context,tlsConf *tls.Config,token [16]byte,ttl time.Duration)(*ResumeLab,error){
 if tlsConf==nil||len(tlsConf.Certificates)==0||tlsConf.RootCAs==nil||tlsConf.InsecureSkipVerify||token==([16]byte{}){return nil,ErrResumeSecurity}
 if ttl<=0{ttl=time.Second}
 ctx,cancel:=context.WithCancel(parent)
 cfg:=tlsConf.Clone();cfg.MinVersion=tls.VersionTLS13
 tcp,e:=tls.Listen("tcp","127.0.0.1:0",cfg);if e!=nil{cancel();return nil,e}
 qc:=cfg.Clone();qc.NextProtos=[]string{resumeALPN}
 udp,e:=quic.ListenAddr("127.0.0.1:0",qc,&quic.Config{MaxIdleTimeout:time.Second})
 if e!=nil{_ =tcp.Close();cancel();return nil,e}
 l:=&ResumeLab{ctx:ctx,cancel:cancel,token:token,tls:tlsConf.Clone(),ttl:ttl,tcp:tcp,udp:udp,states:map[[16]byte]*resumeState{}}
 go l.acceptTCP();go l.acceptQUIC()
 go func(){<-ctx.Done();l.Close()}()
 return l,nil
}
func (l *ResumeLab) Close(){l.once.Do(func(){l.cancel();_ =l.tcp.Close();_ =l.udp.Close()})}
func (l *ResumeLab) SetFaults(f ...ResumeFault){l.mu.Lock();defer l.mu.Unlock();l.faults=append([]ResumeFault(nil),f...);l.seen=0;l.triggered=0}
func (l *ResumeLab) cleanup(now time.Time){
 for id,s:=range l.states{
  if now.Sub(s.last)>l.ttl{
   if !s.delivered{l.retained-=int(s.length)}
   delete(l.states,id)
  }
 }
}
func (l *ResumeLab) Counters()(sessions,bytes,deliveries,duplicates,faults int){
 l.mu.Lock();defer l.mu.Unlock();l.cleanup(time.Now())
 return len(l.states),l.retained,l.delivered,l.duplicates,l.triggered
}
func (l *ResumeLab) acceptTCP(){for{c,e:=l.tcp.Accept();if e!=nil{return};go l.serve(c,"tcp",func(){_ =c.Close()})}}
func (l *ResumeLab) acceptQUIC(){for{
 q,e:=l.udp.Accept(l.ctx);if e!=nil{return}
 go func(q quic.Connection){defer q.CloseWithError(0,"");for{
  s,e:=q.AcceptStream(l.ctx);if e!=nil{return}
  go l.serve(s,"quic",func(){_ =q.CloseWithError(9,"injected QUIC break")})
 }}(q)
}}
func signedAck(key [16]byte,status byte,id [16]byte,length,offset uint32,digest [32]byte)[]byte{
 b:=make([]byte,ackLen);b[0]=status;copy(b[1:17],id[:])
 binary.BigEndian.PutUint32(b[17:21],length);binary.BigEndian.PutUint32(b[21:25],offset);copy(b[25:57],digest[:])
 m:=hmac.New(sha256.New,key[:]);_,_=m.Write(b[:57]);copy(b[57:],m.Sum(nil));return b
}
func verifiedAck(r io.Reader,key [16]byte,id [16]byte,length uint32,digest [32]byte,min,max uint32)(uint32,error){
 var b [ackLen]byte
 if _,e:=io.ReadFull(r,b[:]);e!=nil{return 0,e}
 mac:=hmac.New(sha256.New,key[:]);_,_=mac.Write(b[:57])
 if !hmac.Equal(b[57:],mac.Sum(nil))||!hmac.Equal(b[1:17],id[:])||binary.BigEndian.Uint32(b[17:21])!=length||!hmac.Equal(b[25:57],digest[:]){return 0,ErrResumeSecurity}
 if b[0]==2{return 0,ErrResumeExpired}
 if b[0]!=1{return 0,ErrResumeSecurity}
 off:=binary.BigEndian.Uint32(b[21:25])
 if off<min||off>max||off>uint32((int(length)+FrameBytes-1)/FrameBytes){return 0,ErrResumeSecurity}
 return off,nil
}
func writeHello(w io.Writer,id [16]byte,digest [32]byte,length uint32,token [16]byte)error{
 var b [helloLen]byte;b[0]=1;copy(b[1:17],id[:]);copy(b[17:49],digest[:])
 binary.BigEndian.PutUint32(b[49:53],length);copy(b[53:69],token[:]);_,e:=w.Write(b[:]);return e
}
func (l *ResumeLab) start(path string,id [16]byte,digest [32]byte,length uint32,token [16]byte)(uint32,error){
 l.mu.Lock();defer l.mu.Unlock();now:=time.Now();l.cleanup(now)
 if !hmac.Equal(token[:],l.token[:]){return 0,ErrResumeSecurity}
 owner:=sha256.Sum256(token[:])
 if s:=l.states[id];s!=nil{
  if s.owner!=owner||s.digest!=digest||s.length!=length{return 0,ErrResumeSecurity}
  s.last=now;return s.next,nil
 }
 if path!="quic"||length==0||length>MaxPayloadBytes||len(l.states)>=maxResumeSessions||l.retained+int(length)>maxResumeSessions*MaxPayloadBytes{return 0,ErrResumeExpired}
 count:=(int(length)+FrameBytes-1)/FrameBytes
 l.states[id]=&resumeState{id:id,digest:digest,owner:owner,length:length,frames:make([][]byte,count),last:now}
 l.retained+=int(length);return 0,nil
}
func (l *ResumeLab) add(id [16]byte,digest [32]byte,token [16]byte,seq uint32,payload []byte)(uint32,error){
 l.mu.Lock();defer l.mu.Unlock();l.cleanup(time.Now());s:=l.states[id]
 if s==nil{return 0,ErrResumeExpired}
 if s.owner!=sha256.Sum256(token[:])||s.digest!=digest||s.delivered{return 0,ErrResumeSecurity}
 if seq>s.next||seq>=uint32(len(s.frames)){return 0,ErrResumeSecurity}
 want:=FrameBytes;if seq==uint32(len(s.frames)-1){want=int(s.length)-int(seq)*FrameBytes}
 if len(payload)!=want{return 0,ErrResumeSecurity}
 if seq<s.next{
  if !hmac.Equal(s.frames[seq],payload){return 0,ErrResumeSecurity}
  l.duplicates++;s.duplicates++
 }else{s.frames[seq]=append([]byte(nil),payload...);s.next++}
 s.last=time.Now();return s.next,nil
}
func (l *ResumeLab) finish(id [16]byte,digest [32]byte,token [16]byte)(uint32,error){
 l.mu.Lock();defer l.mu.Unlock();l.cleanup(time.Now());s:=l.states[id]
 if s==nil{return 0,ErrResumeExpired}
 if s.owner!=sha256.Sum256(token[:])||s.digest!=digest||s.next!=uint32(len(s.frames))&& !s.delivered{return 0,ErrResumeSecurity}
 if !s.delivered{
  h:=sha256.New();for _,f:=range s.frames{_,_=h.Write(f)}
  var calculated [32]byte;copy(calculated[:],h.Sum(nil))
  if calculated!=digest{return 0,ErrResumeSecurity}
  s.delivered=true;l.delivered++;l.retained-=int(s.length);s.frames=nil
 }
 s.last=time.Now();return s.next,nil
}
func (l *ResumeLab) inject(path string)string{
 l.mu.Lock();defer l.mu.Unlock();l.seen++
 for i:=range l.faults{f:=&l.faults[i]
  if f.Path==path&&f.After==l.seen&&f.Action!=""{action:=f.Action;f.Action="";l.triggered++;return action}
 }
 return ""
}
func (l *ResumeLab) serve(c io.ReadWriteCloser,path string,kill func()){
 defer c.Close();var h [helloLen]byte
 if _,e:=io.ReadFull(c,h[:]);e!=nil||h[0]!=1{return}
 var id [16]byte;copy(id[:],h[1:17])
 var digest [32]byte;copy(digest[:],h[17:49])
 length:=binary.BigEndian.Uint32(h[49:53])
 var token [16]byte;copy(token[:],h[53:69])
 if !hmac.Equal(token[:],l.token[:]){return}
 offset,e:=l.start(path,id,digest,length,token)
 if e!=nil{status:=byte(3);if errors.Is(e,ErrResumeExpired){status=2};_,_=c.Write(signedAck(l.token,status,id,length,0,digest));return}
 if _,e=c.Write(signedAck(l.token,1,id,length,offset,digest));e!=nil{return}
 for{
  var op [1]byte;if _,e:=io.ReadFull(c,op[:]);e!=nil{return}
  if op[0]==3{
   offset,e=l.finish(id,digest,token);if e!=nil{return}
   _,_=c.Write(signedAck(l.token,1,id,length,offset,digest));return
  }
  if op[0]!=2{return}
  var header [6]byte;if _,e:=io.ReadFull(c,header[:]);e!=nil{return}
  seq:=binary.BigEndian.Uint32(header[:4]);n:=int(binary.BigEndian.Uint16(header[4:]))
  if n<1||n>FrameBytes{return}
  data:=make([]byte,n);if _,e:=io.ReadFull(c,data);e!=nil{return}
  offset,e=l.add(id,digest,token,seq,data);if e!=nil{return}
  action:=l.inject(path)
  if action=="close"{kill();return}
  if action=="timeout"{<-l.ctx.Done();return}
  ackOffset:=offset
  if action=="bad-offset"{ackOffset+=2}
  ack:=signedAck(l.token,1,id,length,ackOffset,digest)
  if action=="corrupt-ack"{ack[len(ack)-1]^=0xff}
  if _,e:=c.Write(ack);e!=nil{return}
 }
}
func (l *ResumeLab) dial(ctx context.Context,path string)(io.ReadWriteCloser,error){
 tc:=l.tls.Clone();tc.Certificates=nil;tc.MinVersion=tls.VersionTLS13
 if tc.InsecureSkipVerify||tc.RootCAs==nil{return nil,ErrResumeSecurity}
 if path=="quic"{
  tc.NextProtos=[]string{resumeALPN}
  q,e:=quic.DialAddr(ctx,l.udp.Addr().String(),tc,nil);if e!=nil{return nil,e}
  s,e:=q.OpenStreamSync(ctx);if e!=nil{_ =q.CloseWithError(0,"");return nil,e}
  return &ownedQUIC{Stream:s,connection:q},nil
 }
 d:=tls.Dialer{Config:tc};return d.DialContext(ctx,"tcp",l.tcp.Addr().String())
}
func deadline(c io.ReadWriteCloser,d time.Time){if x,ok:=c.(interface{SetDeadline(time.Time)error});ok{_ =x.SetDeadline(d)}}
func sendFrame(w io.Writer,seq uint32,p []byte)(int,error){
 if len(p)<1||len(p)>FrameBytes{return 0,ErrResumeSecurity}
 b:=make([]byte,7+len(p));b[0]=2;binary.BigEndian.PutUint32(b[1:5],seq);binary.BigEndian.PutUint16(b[5:7],uint16(len(p)));copy(b[7:],p)
 n,e:=w.Write(b);if e==nil&&n!=len(b){e=io.ErrShortWrite};return n,e
}
func resumeCertificateError(err error)bool{
 var verify *tls.CertificateVerificationError
 var unknown x509.UnknownAuthorityError
 var invalid x509.CertificateInvalidError
 var hostname x509.HostnameError
 return errors.As(err,&verify)||errors.As(err,&unknown)||errors.As(err,&invalid)||errors.As(err,&hostname)
}
func (l *ResumeLab) Run(ctx context.Context,id [16]byte,payload []byte,token [16]byte,retries int,timeout time.Duration)(ResumeMetrics,error){
 start:=time.Now();m:=ResumeMetrics{}
 if id==([16]byte{})||len(payload)==0||len(payload)>MaxPayloadBytes||retries<0||retries>maxResumeRetries||timeout<=0{return m,ErrResumeSecurity}
 digest:=sha256.Sum256(payload);length:=uint32(len(payload));total:=uint32((len(payload)+FrameBytes-1)/FrameBytes)
 var confirmed,sent uint32
 recoveryStart:=time.Time{}
 for attempt:=0;attempt<=retries;attempt++{
  if e:=ctx.Err();e!=nil{return m,e}
  m.Retries=attempt;path:="quic";if attempt>0{path="tcp"}
  dialCtx,cancel:=context.WithTimeout(ctx,timeout*3);c,e:=l.dial(dialCtx,path);cancel()
  if e!=nil{
   if resumeCertificateError(e)||errors.Is(e,ErrResumeSecurity){return m,errors.Join(ErrResumeSecurity,e)}
   if attempt==retries{return m,errors.Join(ErrResumeExhausted,e)}
   if recoveryStart.IsZero(){recoveryStart=time.Now()};continue
  }
  deadline(c,time.Now().Add(timeout))
  if e=writeHello(c,id,digest,length,token);e==nil{
   var off uint32;off,e=verifiedAck(c,token,id,length,digest,confirmed,sent)
   if e==nil{
    confirmed=off
    for seq:=off;seq<total;seq++{
     begin:=int(seq)*FrameBytes;end:=begin+FrameBytes;if end>len(payload){end=len(payload)}
     // Bound total application frame writes across all reconnect attempts,
     // not only each individual socket. The cap is twice the logical stream.
     if m.SentBytes+7+(end-begin)>2*(len(payload)+int(total)*7){
      e=ErrBudgetExceeded;break
     }
     n,writeErr:=sendFrame(c,seq,payload[begin:end]);m.SentBytes+=n
     if seq+1>sent{sent=seq+1}
     if writeErr!=nil{e=writeErr;break}
     ack,ackErr:=verifiedAck(c,token,id,length,digest,confirmed,sent)
     if ackErr!=nil{e=ackErr;break}
     if ack<seq+1{e=ErrResumeSecurity;break}
     confirmed=ack
    }
    if e==nil&&confirmed==total{
     _,e=c.Write([]byte{3})
     if e==nil{_,e=verifiedAck(c,token,id,length,digest,total,total)}
     if e==nil{
      m.Success=true;m.CompleteBytes=len(payload);m.SHA256=fmt.Sprintf("%x",digest)
      m.DurationMS=time.Since(start).Milliseconds()
      if !recoveryStart.IsZero(){m.RecoveryMS=time.Since(recoveryStart).Milliseconds()}
      _=c.Close()
      m.ActiveSessions,m.RetainedBytes,m.Deliveries,m.Duplicates,m.Faults=l.Counters()
      m.ExtraBytes=m.SentBytes-len(payload)-int(total)*7
      return m,nil
     }
    }
   }
  }
  _=c.Close()
  if errors.Is(e,ErrResumeSecurity)||errors.Is(e,ErrResumeExpired)||errors.Is(e,ErrBudgetExceeded){return m,e}
  if attempt==0&&sent==0{return m,errors.Join(ErrResumeSecurity,e)}
  if recoveryStart.IsZero(){recoveryStart=time.Now()}
 }
 m.DurationMS=time.Since(start).Milliseconds()
 m.ActiveSessions,m.RetainedBytes,m.Deliveries,m.Duplicates,m.Faults=l.Counters()
 return m,ErrResumeExhausted
}
func (l *ResumeLab) Probe(ctx context.Context,id [16]byte,digest [32]byte,length uint32,token [16]byte)error{
 c,e:=l.dial(ctx,"tcp");if e!=nil{return e};defer c.Close();deadline(c,time.Now().Add(400*time.Millisecond))
 if e=writeHello(c,id,digest,length,token);e!=nil{return e}
 _,e=verifiedAck(c,token,id,length,digest,0,uint32((int(length)+FrameBytes-1)/FrameBytes));return e
}
