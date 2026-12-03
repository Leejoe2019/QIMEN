package socketlab

// A deliberately isolated, loopback-only SOCKS5 stream-resume experiment.
// This wire protocol is NOT compatible with QIMEN's production tunnel protocol.
// Both the SOCKS5-facing connection and the target TCP connection survive
// QUIC path loss. Only the encrypted hop between them is replaced.

import (
 "bytes"
 "context"
 "crypto/hmac"
 "crypto/rand"
 "crypto/sha256"
 "crypto/tls"
 "encoding/binary"
 "errors"
 "fmt"
 "io"
 "net"
 "sync"
 "sync/atomic"
 "time"

 quic "github.com/quic-go/quic-go"
)

const (
 streamALPN="qimen-local-socks-resume-v1"
 maxStreamBytes=2*1024*1024
 maxStreamSessions=4
 streamFrameBytes=4096
 maxStreamRetries=2
 streamHeaderSize=128
 streamAckSize=85
)
var ErrStreamExpired=errors.New("stream resume state unavailable or expired")
var ErrStreamAuth=errors.New("stream resume authentication invalid")
var ErrStreamLimit=errors.New("stream buffer or retry limit reached")
var ErrStreamPath=errors.New("stream transport unavailable")
type StreamFault struct {Direction string; At uint64; OnPath string; Once bool}
type StreamEvent struct {
 Direction string `json:"direction"`
 Path string `json:"path"`
 Ack uint64 `json:"ack"`
 Sent uint64 `json:"sent"`
 Retry int `json:"retry"`
 Name string `json:"name"`
}
type StreamResult struct{
 SessionID string `json:"session"`
 TargetDials int64 `json:"target_dials"`
 SOCKSAccepts int64 `json:"socks_accepts"`
 TargetBytesUp uint64 `json:"target_bytes_up"`
 TargetBytesDown uint64 `json:"target_bytes_down"`
 Attempts int `json:"attempts"`
 FailureCount int `json:"failures"`
 DuplicateBytes uint64 `json:"duplicate_bytes"`
 EventCount int `json:"event_count"`
 PeakPending int `json:"peak_pending"`
 Remaining int `json:"remaining"`
}
type streamSession struct{
 id [16]byte
 target net.Conn
 targetAddr string
 tokenProof [32]byte
 created,last time.Time
 mu sync.Mutex
 // Indexed by stream direction. ACKs are committed after application bytes
 // were written to their final TCP destination, not after QUIC receipt.
 ack [2]uint64
 pending [2][]byte
 eof [2]bool
 closed bool
}
type StreamLab struct{
 ctx context.Context;cancel context.CancelFunc
 token [16]byte
 tls *tls.Config
 tcp net.Listener
 udp *quic.Listener
 socks net.Listener
 ttl time.Duration
 mu sync.Mutex
 sessions map[[16]byte]*streamSession
 events []StreamEvent
 faults []StreamFault
 targetDials,socksAccepts atomic.Int64
 failTCP atomic.Bool
 failQUIC atomic.Bool
 stopOnce sync.Once
}

func NewStreamLab(parent context.Context,cert *tls.Config,token [16]byte,ttl time.Duration)(*StreamLab,error){
 if cert==nil||len(cert.Certificates)==0||cert.RootCAs==nil||cert.InsecureSkipVerify||token==([16]byte{}){return nil,ErrStreamAuth}
 if ttl<=0{ttl=2*time.Second}
 ctx,cancel:=context.WithCancel(parent)
 tlsTCP:=cert.Clone();tlsTCP.MinVersion=tls.VersionTLS13
 tcp,e:=tls.Listen("tcp","127.0.0.1:0",tlsTCP)
 if e!=nil{cancel();return nil,e}
 tlsQUIC:=tlsTCP.Clone();tlsQUIC.NextProtos=[]string{streamALPN}
 udp,e:=quic.ListenAddr("127.0.0.1:0",tlsQUIC,&quic.Config{MaxIdleTimeout:time.Second})
 if e!=nil{_ =tcp.Close();cancel();return nil,e}
 socks,e:=net.Listen("tcp","127.0.0.1:0")
 if e!=nil{_ =tcp.Close();_ =udp.Close();cancel();return nil,e}
 l:=&StreamLab{ctx:ctx,cancel:cancel,token:token,tls:cert.Clone(),tcp:tcp,udp:udp,socks:socks,ttl:ttl,sessions:map[[16]byte]*streamSession{}}
 go l.serveTCP();go l.serveQUIC();go l.serveSOCKS();go func(){<-ctx.Done();l.Close()}()
 return l,nil
}
func (l *StreamLab) Close(){l.stopOnce.Do(func(){
 l.cancel();_ =l.socks.Close();_ =l.tcp.Close();_ =l.udp.Close()
 l.mu.Lock();defer l.mu.Unlock()
 for _,s:=range l.sessions{s.mu.Lock();s.closed=true;_ =s.target.Close();s.mu.Unlock()}
 l.sessions=map[[16]byte]*streamSession{}
})}
func (l *StreamLab) SOCKSAddr()string{return l.socks.Addr().String()}
func (l *StreamLab) StopTCP(){l.failTCP.Store(true)}
func (l *StreamLab) SetFaults(f ...StreamFault){l.mu.Lock();l.faults=append([]StreamFault(nil),f...);l.mu.Unlock()}
func (l *StreamLab) log(ev StreamEvent){l.mu.Lock();l.events=append(l.events,ev);l.mu.Unlock()}
func (l *StreamLab) Events()[]StreamEvent{l.mu.Lock();defer l.mu.Unlock();return append([]StreamEvent(nil),l.events...)}
func (l *StreamLab) cleanup(){
 now:=time.Now()
 for id,s:=range l.sessions{
  s.mu.Lock()
  expired:=now.Sub(s.last)>l.ttl
  if expired{s.closed=true;_ =s.target.Close()}
  s.mu.Unlock()
  if expired{delete(l.sessions,id)}
 }
}
func (l *StreamLab) Snapshot()StreamResult{
 l.mu.Lock();defer l.mu.Unlock();l.cleanup()
 result:=StreamResult{TargetDials:l.targetDials.Load(),SOCKSAccepts:l.socksAccepts.Load(),EventCount:len(l.events),Remaining:len(l.sessions)}
 for _,s:=range l.sessions{
  s.mu.Lock()
  result.TargetBytesUp+=s.ack[0];result.TargetBytesDown+=s.ack[1]
  for _,pending:=range s.pending{result.PeakPending+=len(pending)}
  s.mu.Unlock()
 }
 return result
}
func (l *StreamLab) serveTCP(){for{
 c,e:=l.tcp.Accept();if e!=nil{return}
 go l.handleTransport(c,"tcp",func(){_ =c.Close()})
}}
func (l *StreamLab) serveQUIC(){for{
 q,e:=l.udp.Accept(l.ctx);if e!=nil{return}
 go func(q quic.Connection){defer q.CloseWithError(0,"");for{
  stream,e:=q.AcceptStream(l.ctx);if e!=nil{return}
  go l.handleTransport(stream,"quic",func(){_ =q.CloseWithError(42,"injected QUIC interruption")})
 }}(q)
}}
func streamProof(token [16]byte,id [16]byte,target string)[32]byte{
 h:=hmac.New(sha256.New,token[:]);_,_=h.Write(id[:]);_,_=h.Write([]byte(target))
 var proof [32]byte;copy(proof[:],h.Sum(nil));return proof
}
func (l *StreamLab) getSession(id [16]byte,target string,proof [32]byte,path string)(*streamSession,error){
 l.mu.Lock();defer l.mu.Unlock();l.cleanup()
 if existing:=l.sessions[id];existing!=nil{
  existing.mu.Lock();valid:=!existing.closed&&existing.targetAddr==target&&hmac.Equal(existing.tokenProof[:],proof[:]);if valid{existing.last=time.Now()};existing.mu.Unlock()
  if !valid{return nil,ErrStreamAuth}
  return existing,nil
 }
 if path!="quic"||len(l.sessions)>=maxStreamSessions{return nil,ErrStreamExpired}
 // Never permit arbitrary remote destinations even in experimental mode.
 host,_,e:=net.SplitHostPort(target);if e!=nil{return nil,ErrStreamAuth}
 if host!="127.0.0.1"&&host!="::1"&&host!="localhost"{return nil,ErrStreamAuth}
 d:=net.Dialer{Timeout:600*time.Millisecond}
 c,e:=d.DialContext(l.ctx,"tcp",target);if e!=nil{return nil,e}
 l.targetDials.Add(1)
 s:=&streamSession{id:id,target:c,targetAddr:target,tokenProof:proof,created:time.Now(),last:time.Now()}
 l.sessions[id]=s
 return s,nil
}
func ackPacket(token [16]byte,id [16]byte,up,down uint64,eofUp,eofDown bool)[]byte{
 b:=make([]byte,streamAckSize);b[0]=4;copy(b[1:17],id[:])
 binary.BigEndian.PutUint64(b[17:25],up);binary.BigEndian.PutUint64(b[25:33],down)
 if eofUp{b[33]=1};if eofDown{b[34]=1}
 h:=hmac.New(sha256.New,token[:]);_,_=h.Write(b[:53]);copy(b[53:],h.Sum(nil))
 return b
}
func parseAck(r io.Reader,token [16]byte,id [16]byte,maxUp,maxDown uint64)(uint64,uint64,bool,bool,error){
 b:=make([]byte,streamAckSize)
 if _,e:=io.ReadFull(r,b);e!=nil{return 0,0,false,false,e}
 h:=hmac.New(sha256.New,token[:]);_,_=h.Write(b[:53])
 if b[0]!=4||!hmac.Equal(b[1:17],id[:])||!hmac.Equal(h.Sum(nil),b[53:]){return 0,0,false,false,ErrStreamAuth}
 up:=binary.BigEndian.Uint64(b[17:25]);down:=binary.BigEndian.Uint64(b[25:33])
 if up>maxUp||down>maxDown{return 0,0,false,false,ErrStreamAuth}
 return up,down,b[33]==1,b[34]==1,nil
}
func writeFull(w io.Writer,b []byte)error{for len(b)>0{n,e:=w.Write(b);if e!=nil{return e};if n==0{return io.ErrShortWrite};b=b[n:]};return nil}
func writeData(w io.Writer,direction byte,offset uint64,p []byte)error{
 if len(p)>streamFrameBytes{return ErrStreamLimit}
 b:=make([]byte,12+len(p));b[0]=2;b[1]=direction
 binary.BigEndian.PutUint64(b[2:10],offset);binary.BigEndian.PutUint16(b[10:12],uint16(len(p)))
 copy(b[12:],p);return writeFull(w,b)
}
func readData(r io.Reader)(byte,uint64,[]byte,error){
 var head [12]byte
 if _,e:=io.ReadFull(r,head[:]);e!=nil{return 0,0,nil,e}
 if head[0]!=2||head[1]>1{return 0,0,nil,ErrStreamAuth}
 n:=int(binary.BigEndian.Uint16(head[10:]));if n>streamFrameBytes{return 0,0,nil,ErrStreamLimit}
 b:=make([]byte,n);_,e:=io.ReadFull(r,b);return head[1],binary.BigEndian.Uint64(head[2:]),b,e
}
func (l *StreamLab) inject(path string,direction string,offset uint64)bool{
 l.mu.Lock();defer l.mu.Unlock()
 for i:=range l.faults{
  f:=&l.faults[i]
  if f.OnPath==path&&f.Direction==direction&&offset>=f.At&&(!f.Once){
   f.Once=true;return true
  }
 }
 return false
}
func (l *StreamLab) handleTransport(c io.ReadWriteCloser,path string,kill func()){
 defer c.Close()
 // Version, session identity, target, HMAC are fixed-size bounded.
 var hdr [19]byte
 if _,e:=io.ReadFull(c,hdr[:]);e!=nil||hdr[0]!=1{return}
 var id [16]byte;copy(id[:],hdr[1:17])
 n:=int(binary.BigEndian.Uint16(hdr[17:]));if n==0||n>128{return}
 targetRaw:=make([]byte,n);if _,e:=io.ReadFull(c,targetRaw);e!=nil{return}
 target:=string(targetRaw)
 var proof [32]byte;if _,e:=io.ReadFull(c,proof[:]);e!=nil{return}
 check:=streamProof(l.token,id,target)
 if !hmac.Equal(check[:],proof[:]){return}
 s,e:=l.getSession(id,target,proof,path);if e!=nil{return}
 s.mu.Lock();up,down:=s.ack[0],s.ack[1];eu,ed:=s.eof[0],s.eof[1];s.mu.Unlock()
 if e:=writeFull(c,ackPacket(l.token,id,up,down,eu,ed));e!=nil{return}
 // Only one active secure hop per session; target socket remains held when
 // the hop ends. Direction 0: SOCKS to target, 1: target to SOCKS.
 for{
  var op [1]byte;if _,e:=io.ReadFull(c,op[:]);e!=nil{return}
  if op[0]==5{ // direction-level FIN
   var d [1]byte;if _,e:=io.ReadFull(c,d[:]);e!=nil||d[0]>1{return}
   s.mu.Lock();s.eof[d[0]]=true;s.last=time.Now();s.mu.Unlock()
   if d[0]==0{if cw,ok:=s.target.(interface{CloseWrite()error});ok{_ =cw.CloseWrite()}}
   if e:=writeFull(c,ackPacket(l.token,id,s.ack[0],s.ack[1],s.eof[0],s.eof[1]));e!=nil{return}
   continue
  }
  if op[0]!=2{return}
  // Have already consumed op, read remaining frame header.
  var tail [11]byte;if _,e:=io.ReadFull(c,tail[:]);e!=nil{return}
  d:=tail[0];if d>1{return}
  offset:=binary.BigEndian.Uint64(tail[1:9]);n:=int(binary.BigEndian.Uint16(tail[9:]))
  if n==0||n>streamFrameBytes{return}
  data:=make([]byte,n);if _,e:=io.ReadFull(c,data);e!=nil{return}
  s.mu.Lock()
  expected:=s.ack[d]
  if offset!=expected||uint64(n)+expected>maxStreamBytes{s.mu.Unlock();return}
  if d!=0{s.mu.Unlock();return} // server's downstream is read from target
  _,e=io.Copy(s.target,bytes.NewReader(data))
  if e!=nil{s.mu.Unlock();return}
  s.ack[0]+=uint64(n);s.last=time.Now()
  up,down=s.ack[0],s.ack[1]
  s.mu.Unlock()
  if l.inject(path,"up",up){kill();return}
  if e:=writeFull(c,ackPacket(l.token,id,up,down,s.eof[0],s.eof[1]));e!=nil{return}
 }
}
func (l *StreamLab) serveSOCKS(){for{
 c,e:=l.socks.Accept();if e!=nil{return}
 l.socksAccepts.Add(1);go l.handleSOCKS(c)
}}
func (l *StreamLab) handleSOCKS(local net.Conn){
 defer local.Close()
 _=local.SetDeadline(time.Now().Add(3*time.Second))
 var hdr [2]byte;if _,e:=io.ReadFull(local,hdr[:]);e!=nil||hdr[0]!=5{return}
 methods:=make([]byte,int(hdr[1]));if _,e:=io.ReadFull(local,methods);e!=nil{return}
 ok:=false;for _,m:=range methods{if m==0{ok=true}}
 if !ok{_,_=local.Write([]byte{5,255});return}
 if _,e:=local.Write([]byte{5,0});e!=nil{return}
 var req [4]byte;if _,e:=io.ReadFull(local,req[:]);e!=nil||req[0]!=5||req[1]!=1{return}
 var host string
 switch req[3]{
 case 1:var ip [4]byte;if _,e:=io.ReadFull(local,ip[:]);e!=nil{return};host=net.IP(ip[:]).String()
 case 3:var n [1]byte;if _,e:=io.ReadFull(local,n[:]);e!=nil||n[0]==0{return};buf:=make([]byte,int(n[0]));if _,e:=io.ReadFull(local,buf);e!=nil{return};host=string(buf)
 default:return
 }
 var port [2]byte;if _,e:=io.ReadFull(local,port[:]);e!=nil{return}
 target:=net.JoinHostPort(host,fmt.Sprint(binary.BigEndian.Uint16(port[:])))
 if host!="localhost"&&host!="127.0.0.1"{return}
 var id [16]byte;if _,e:=rand.Read(id[:]);e!=nil{return}
 // A new local SOCKS socket is admitted once, independently of the hop.
 transport,e:=l.connectHop(l.ctx,"quic",id,target)
 if e!=nil{return}
 defer transport.socket.Close()
 if e:=writeFull(local,[]byte{5,0,0,1,127,0,0,1,0,0});e!=nil{return}
 _=local.SetDeadline(time.Time{})
 // Experimental half-duplex baseline: client application data stays on the
 // same SOCKS connection and target TCP socket while QUIC is replaced.
 _=l.uploadLoop(local,transport,id,target)
}
func (l *StreamLab) dial(ctx context.Context,path string)(io.ReadWriteCloser,error){
 cfg:=l.tls.Clone();cfg.Certificates=nil;cfg.MinVersion=tls.VersionTLS13
 if cfg.InsecureSkipVerify||cfg.RootCAs==nil{return nil,ErrStreamAuth}
 if path=="quic"{
  if l.failQUIC.Load(){return nil,ErrStreamPath}
  cfg.NextProtos=[]string{streamALPN}
  q,e:=quic.DialAddr(ctx,l.udp.Addr().String(),cfg,nil);if e!=nil{return nil,e}
  s,e:=q.OpenStreamSync(ctx);if e!=nil{_ =q.CloseWithError(0,"");return nil,e}
  return &ownedQUIC{Stream:s,connection:q},nil
 }
 if l.failTCP.Load(){return nil,ErrStreamPath}
 d:=tls.Dialer{Config:cfg};return d.DialContext(ctx,"tcp",l.tcp.Addr().String())
}
type streamHop struct{socket io.ReadWriteCloser;id [16]byte;up,down uint64}
func (l *StreamLab) connectHop(ctx context.Context,path string,id [16]byte,target string)(*streamHop,error){
 dialCtx,cancel:=context.WithTimeout(ctx,600*time.Millisecond);defer cancel()
 c,e:=l.dial(dialCtx,path);if e!=nil{return nil,e}
 if d,ok:=c.(interface{SetDeadline(time.Time)error});ok{_ =d.SetDeadline(time.Now().Add(900*time.Millisecond))}
 n:=len(target);if n>128{c.Close();return nil,ErrStreamAuth}
 hello:=make([]byte,19+n+32);hello[0]=1;copy(hello[1:17],id[:]);binary.BigEndian.PutUint16(hello[17:19],uint16(n));copy(hello[19:],target)
 p:=streamProof(l.token,id,target);copy(hello[19+n:],p[:])
 if e=writeFull(c,hello);e!=nil{c.Close();return nil,e}
 up,down,_,_,e:=parseAck(c,l.token,id,maxStreamBytes,maxStreamBytes)
 if e!=nil{c.Close();return nil,e}
 l.log(StreamEvent{Path:path,Ack:up,Sent:down,Name:"attach"})
 return &streamHop{socket:c,id:id,up:up,down:down},nil
}
func (l *StreamLab) uploadLoop(local net.Conn,hop *streamHop,id [16]byte,target string)error{
 defer hop.socket.Close()
 buf:=make([]byte,streamFrameBytes)
 retries:=0
 // Limit buffered application bytes while awaiting ACK and transport swaps.
 pending:=make([]byte,0,streamFrameBytes)
 for{
  if len(pending)==0{
   _=local.SetReadDeadline(time.Now().Add(2*time.Second))
   n,e:=local.Read(buf)
   if n>0{pending=append(pending,buf[:n]...)}
   if n==0&&e==io.EOF{return nil}
   if n==0&&e!=nil{return e}
  }
  if uint64(len(pending))+hop.up>maxStreamBytes{return ErrStreamLimit}
  if d,ok:=hop.socket.(interface{SetDeadline(time.Time)error});ok{_ =d.SetDeadline(time.Now().Add(350*time.Millisecond))}
  if e:=writeData(hop.socket,0,hop.up,pending);e==nil{
   var ackUp,ackDown uint64
   ackUp,ackDown,_,_,e=parseAck(hop.socket,l.token,id,hop.up+uint64(len(pending)),maxStreamBytes)
   _=ackDown
   if e==nil{
    if ackUp<hop.up||ackUp>hop.up+uint64(len(pending)){return ErrStreamAuth}
    confirmed:=int(ackUp-hop.up)
    pending=pending[confirmed:];hop.up=ackUp
    l.log(StreamEvent{Direction:"up",Path:"active",Ack:hop.up,Name:"confirmed"})
    continue
   }
  }else{_ =e}
  if retries>=maxStreamRetries{return ErrStreamLimit}
  retries++
  old:=hop.socket;_ =old.Close()
  next,e:=l.connectHop(l.ctx,"tcp",id,target)
  if e!=nil{return e}
  if next.up<hop.up||next.up>hop.up+uint64(len(pending)){next.socket.Close();return ErrStreamAuth}
  discard:=int(next.up-hop.up);pending=pending[discard:]
  hop=next
  l.log(StreamEvent{Direction:"up",Path:"tcp",Ack:hop.up,Retry:retries,Name:"resume"})
 }
}
