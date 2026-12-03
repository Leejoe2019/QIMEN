package socketlab

// An isolated, loopback-only SOCKS5 CONNECT integration experiment.
// It is NOT the QIMEN production wire protocol and has no production flags.
// A server-side target TCP socket survives a QUIC hop failure. Framed,
// authenticated TLS/TCP subsequently carries only unconfirmed bytes.
import (
 "bytes"
 "context"
 "crypto/hmac"
 "crypto/rand"
 "crypto/sha256"
 "crypto/tls"
 "crypto/x509"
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
 streamALPN="qimen-loopback-socks-resume-v2"
 maxStreamBytes=2*1024*1024
 maxStreamSessions=4
 streamFrameBytes=4096
 maxStreamRetries=2
 streamAckSize=85
)
var ErrStreamExpired=errors.New("stream session expired or not found")
var ErrStreamAuth=errors.New("stream session authentication or offset invalid")
var ErrStreamLimit=errors.New("stream memory, time, or recovery limit")
var ErrStreamPath=errors.New("stream transport path unavailable")

type StreamFault struct{Direction string; At uint64; OnPath string; Once bool}
type StreamEvent struct {
 Direction string `json:"direction"`
 Path string `json:"path"`
 Ack uint64 `json:"ack"`
 Sent uint64 `json:"sent"`
 Retry int `json:"retry"`
 Name string `json:"name"`
}
type StreamResult struct{
 TargetDials int64 `json:"target_dials"`
 SOCKSAccepts int64 `json:"socks_accepts"`
 TargetBytesUp uint64 `json:"target_bytes_up"`
 TargetBytesDown uint64 `json:"target_bytes_down"`
 EventCount int `json:"event_count"`
 PeakPending int `json:"peak_pending"`
 Remaining int `json:"remaining"`
 Faults int `json:"faults"`
 DuplicateBytes uint64 `json:"duplicate_bytes"`
}
type streamSession struct{
 id [16]byte
 target net.Conn
 targetAddr string
 proof [32]byte
 last time.Time
 mu sync.Mutex
 up uint64
 downAck uint64
 downData []byte
 eofUp,eofDown bool
 active bool
 closed bool
}
type StreamLab struct{
 ctx context.Context
 cancel context.CancelFunc
 token [16]byte
 tls *tls.Config
 tcp net.Listener
 udp *quic.Listener
 socks net.Listener
 ttl time.Duration
 mu sync.Mutex
 sessions map[[16]byte]*streamSession
 events []StreamEvent
 emit func(StreamEvent)
 faults []StreamFault
 faultCount int
 targetDials,socksAccepts atomic.Int64
 duplicateBytes atomic.Uint64
 failTCP atomic.Bool
 disableTCPOnFault bool
 remoteAddr string
 allowTCPStart bool
 stopOnce sync.Once
}
func NewStreamLab(parent context.Context,cert *tls.Config,token [16]byte,ttl time.Duration)(*StreamLab,error){
 if cert==nil||len(cert.Certificates)==0||cert.RootCAs==nil||cert.InsecureSkipVerify||token==([16]byte{}){return nil,ErrStreamAuth}
 if ttl<=0{ttl=2*time.Second}
 ctx,cancel:=context.WithCancel(parent)
 tcpCfg:=cert.Clone();tcpCfg.MinVersion=tls.VersionTLS13
 tcp,e:=tls.Listen("tcp","127.0.0.1:0",tcpCfg)
 if e!=nil{cancel();return nil,e}
 quicCfg:=tcpCfg.Clone();quicCfg.NextProtos=[]string{streamALPN}
 udp,e:=quic.ListenAddr("127.0.0.1:0",quicCfg,&quic.Config{MaxIdleTimeout:time.Second})
 if e!=nil{_ =tcp.Close();cancel();return nil,e}
 socks,e:=net.Listen("tcp","127.0.0.1:0")
 if e!=nil{_ =tcp.Close();_ =udp.Close();cancel();return nil,e}
 l:=&StreamLab{ctx:ctx,cancel:cancel,token:token,tls:cert.Clone(),tcp:tcp,udp:udp,socks:socks,ttl:ttl,sessions:make(map[[16]byte]*streamSession)}
 go l.acceptTCP();go l.acceptQUIC();go l.acceptSOCKS()
 go func(){<-ctx.Done();l.Close()}()
 return l,nil
}
func(l *StreamLab) Close(){l.stopOnce.Do(func(){
 l.cancel()
 if l.socks!=nil{_ =l.socks.Close()}
 if l.tcp!=nil{_ =l.tcp.Close()}
 if l.udp!=nil{_ =l.udp.Close()}
 l.mu.Lock();defer l.mu.Unlock()
 for _,s:=range l.sessions{s.mu.Lock();s.closed=true;_ =s.target.Close();s.mu.Unlock()}
 l.sessions=map[[16]byte]*streamSession{}
})}
func(l *StreamLab) SOCKSAddr()string{return l.socks.Addr().String()}
func(l *StreamLab) TransportAddr()string{return l.tcp.Addr().String()}
func(l *StreamLab) UDPAddr()string{return l.udp.Addr().String()}
func (l *StreamLab) HandleSOCKSConnection(c net.Conn){l.handleSOCKS(c)}
func (l *StreamLab) ServeDetached(ctx context.Context)error {
 <-ctx.Done()
 l.Close()
 return nil
}
func(l *StreamLab) StopTCP(){l.failTCP.Store(true)}
func(l *StreamLab) SetFailTCPOnFault(enabled bool){l.mu.Lock();l.disableTCPOnFault=enabled;l.mu.Unlock()}
func(l *StreamLab) SetFaults(f ...StreamFault){l.mu.Lock();l.faults=append([]StreamFault(nil),f...);l.mu.Unlock()}
func(l *StreamLab) log(e StreamEvent){
 l.mu.Lock();l.events=append(l.events,e);emit:=l.emit;l.mu.Unlock()
 if emit!=nil{emit(e)}
}
func(l *StreamLab) SetEventSink(f func(StreamEvent)){l.mu.Lock();l.emit=f;l.mu.Unlock()}
func(l *StreamLab) Events()[]StreamEvent{l.mu.Lock();defer l.mu.Unlock();return append([]StreamEvent(nil),l.events...)}
func(l *StreamLab) cleanupLocked(){
 now:=time.Now()
 for id,s:=range l.sessions{
  s.mu.Lock();expired:=!s.active&&now.Sub(s.last)>l.ttl
  if expired{s.closed=true;_ =s.target.Close()};s.mu.Unlock()
  if expired{delete(l.sessions,id)}
 }
}
func(l *StreamLab) Snapshot()StreamResult{
 l.mu.Lock();defer l.mu.Unlock();l.cleanupLocked()
 m:=StreamResult{TargetDials:l.targetDials.Load(),SOCKSAccepts:l.socksAccepts.Load(),EventCount:len(l.events),Remaining:len(l.sessions),Faults:l.faultCount,DuplicateBytes:l.duplicateBytes.Load()}
 for _,s:=range l.sessions{s.mu.Lock();m.TargetBytesUp+=s.up;m.TargetBytesDown+=uint64(len(s.downData));m.PeakPending+=len(s.downData);s.mu.Unlock()}
 return m
}
func(l *StreamLab) inject(path,dir string,n uint64)bool{
 l.mu.Lock();defer l.mu.Unlock()
 for i:=range l.faults{f:=&l.faults[i]
  if !f.Once&&f.OnPath==path&&f.Direction==dir&&n>=f.At{
   f.Once=true;l.faultCount++
   if l.disableTCPOnFault&&l.tcp!=nil{_ =l.tcp.Close()}
   return true
  }
 }
 return false
}
func(l *StreamLab) acceptTCP(){for{
 c,e:=l.tcp.Accept();if e!=nil{return}
 go l.handleTransport(c,"tcp",func(){_ =c.Close()})
}}
func(l *StreamLab) acceptQUIC(){for{
 q,e:=l.udp.Accept(l.ctx);if e!=nil{return}
 go func(q quic.Connection){defer q.CloseWithError(0,"");for{
  st,e:=q.AcceptStream(l.ctx);if e!=nil{return}
  go l.handleTransport(st,"quic",func(){_ =q.CloseWithError(42,"injected transport fault")})
 }}(q)
}}
func streamProof(token [16]byte,id [16]byte,target string)[32]byte{
 m:=hmac.New(sha256.New,token[:]);m.Write(id[:]);m.Write([]byte(target))
 var p [32]byte;copy(p[:],m.Sum(nil));return p
}
func(l *StreamLab) session(id [16]byte,target string,p [32]byte,path string)(*streamSession,error){
 l.mu.Lock();defer l.mu.Unlock();l.cleanupLocked()
 if s:=l.sessions[id];s!=nil{
  s.mu.Lock();valid:=!s.closed&&!s.active&&s.targetAddr==target&&hmac.Equal(s.proof[:],p[:])
  if valid{s.active=true;s.last=time.Now()};s.mu.Unlock()
  if !valid{return nil,ErrStreamAuth}
  return s,nil
 }
 if path!="quic" && !(path=="tcp"&&l.allowTCPStart)||len(l.sessions)>=maxStreamSessions{return nil,ErrStreamExpired}
 host,_,err:=net.SplitHostPort(target);if err!=nil||host!="127.0.0.1"&&host!="localhost"&&host!="::1"{return nil,ErrStreamAuth}
 c,e:=(&net.Dialer{Timeout:500*time.Millisecond}).DialContext(l.ctx,"tcp",target);if e!=nil{return nil,e}
 l.targetDials.Add(1)
 s:=&streamSession{id:id,target:c,targetAddr:target,proof:p,last:time.Now(),active:true}
 l.sessions[id]=s;return s,nil
}
func ackPacket(key [16]byte,id [16]byte,up,down uint64,eofUp,eofDown bool)[]byte{
 b:=make([]byte,streamAckSize);b[0]=4;copy(b[1:17],id[:]);binary.BigEndian.PutUint64(b[17:25],up);binary.BigEndian.PutUint64(b[25:33],down)
 if eofUp{b[33]=1};if eofDown{b[34]=1}
 m:=hmac.New(sha256.New,key[:]);m.Write(b[:53]);copy(b[53:],m.Sum(nil));return b
}
func parseAck(r io.Reader,key [16]byte,id [16]byte,maxUp,maxDown uint64)(uint64,uint64,bool,bool,error){
 b:=make([]byte,streamAckSize);if _,e:=io.ReadFull(r,b);e!=nil{return 0,0,false,false,e}
 m:=hmac.New(sha256.New,key[:]);m.Write(b[:53])
 if b[0]!=4||!hmac.Equal(b[1:17],id[:])||!hmac.Equal(m.Sum(nil),b[53:]){return 0,0,false,false,ErrStreamAuth}
 up:=binary.BigEndian.Uint64(b[17:25]);down:=binary.BigEndian.Uint64(b[25:33])
 if up>maxUp||down>maxDown{return 0,0,false,false,ErrStreamAuth}
 return up,down,b[33]!=0,b[34]!=0,nil
}
func writeFull(w io.Writer,b []byte)error{
 for len(b)>0{n,e:=w.Write(b);if e!=nil{return e};if n<=0{return io.ErrShortWrite};b=b[n:]}
 return nil
}
func writeData(w io.Writer,d byte,off uint64,p []byte)error{
 if len(p)==0||len(p)>streamFrameBytes{return ErrStreamLimit}
 b:=make([]byte,12+len(p));b[0]=2;b[1]=d;binary.BigEndian.PutUint64(b[2:10],off)
 binary.BigEndian.PutUint16(b[10:12],uint16(len(p)));copy(b[12:],p);return writeFull(w,b)
}
func readFrameTail(r io.Reader)(byte,uint64,[]byte,error){
 var header [11]byte;if _,e:=io.ReadFull(r,header[:]);e!=nil{return 0,0,nil,e}
 n:=int(binary.BigEndian.Uint16(header[9:11]))
 if header[0]>1||n<1||n>streamFrameBytes{return 0,0,nil,ErrStreamAuth}
 b:=make([]byte,n);_,e:=io.ReadFull(r,b);return header[0],binary.BigEndian.Uint64(header[1:9]),b,e
}
func (l *StreamLab) handleTransport(c io.ReadWriteCloser,path string,kill func()){
 defer c.Close()
 if d,ok:=c.(interface{SetDeadline(time.Time)error});ok{_ =d.SetDeadline(time.Now().Add(7*time.Second))}
 var h [19]byte
 if _,e:=io.ReadFull(c,h[:]);e!=nil||h[0]!=1{return}
 var id [16]byte;copy(id[:],h[1:17]);size:=int(binary.BigEndian.Uint16(h[17:19]))
 if size==0||size>128{return}
 raw:=make([]byte,size);if _,e:=io.ReadFull(c,raw);e!=nil{return};target:=string(raw)
 var proof [32]byte;if _,e:=io.ReadFull(c,proof[:]);e!=nil{return}
 expected:=streamProof(l.token,id,target);if !hmac.Equal(expected[:],proof[:]){return}
 s,e:=l.session(id,target,proof,path);if e!=nil{return}
 defer func(){s.mu.Lock();s.active=false;s.last=time.Now();s.mu.Unlock()}()
 s.mu.Lock();up,down:=s.up,s.downAck;eu,ed:=s.eofUp,s.eofDown;s.mu.Unlock()
 if e:=writeFull(c,ackPacket(l.token,id,up,down,eu,ed));e!=nil{return}
 for{
  var op [1]byte;if _,e:=io.ReadFull(c,op[:]);e!=nil{return}
  switch op[0]{
  case 2: // uplink application data, committed exactly once to target TCP
   d,off,p,e:=readFrameTail(c);if e!=nil||d!=0{return}
   s.mu.Lock()
   if off!=s.up||s.eofUp||s.up+uint64(len(p))>maxStreamBytes{s.mu.Unlock();return}
   n,e:=s.target.Write(p)
   if e!=nil||n!=len(p){s.mu.Unlock();return}
   s.up+=uint64(n);s.last=time.Now()
   up,down=s.up,s.downAck;eu,ed=s.eofUp,s.eofDown;s.mu.Unlock()
   if l.inject(path,"up",up){kill();return}
   if e:=writeFull(c,ackPacket(l.token,id,up,down,eu,ed));e!=nil{return}
  case 6: // client requests one target-to-SOCKS chunk
   s.mu.Lock()
   if int(s.downAck)<len(s.downData){
    off:=s.downAck;end:=int(off)+streamFrameBytes
    if end>len(s.downData){end=len(s.downData)}
    p:=append([]byte(nil),s.downData[off:end]...);s.mu.Unlock()
    if l.inject(path,"down",off+uint64(len(p))){kill();return}
    if e:=writeData(c,1,off,p);e!=nil{return}
    continue
   }
   if s.eofDown{s.mu.Unlock();if e:=writeFull(c,[]byte{5,1});e!=nil{return};continue}
   if len(s.downData)>=maxStreamBytes{s.mu.Unlock();return}
   _=s.target.SetReadDeadline(time.Now().Add(12*time.Millisecond))
   var buf [streamFrameBytes]byte
   n,e:=s.target.Read(buf[:])
   if n>0{
    if len(s.downData)+n>maxStreamBytes{s.mu.Unlock();return}
    off:=uint64(len(s.downData))
    s.downData=append(s.downData,buf[:n]...);s.last=time.Now()
    data:=append([]byte(nil),buf[:n]...);s.mu.Unlock()
    if l.inject(path,"down",off+uint64(n)){kill();return}
    if e:=writeData(c,1,off,data);e!=nil{return}
    continue
   }
   if errors.Is(e,io.EOF){s.eofDown=true}
   eof:=s.eofDown;s.mu.Unlock()
   if eof{if e:=writeFull(c,[]byte{5,1});e!=nil{return}}else{
    if e:=writeFull(c,[]byte{7});e!=nil{return}
   }
  case 4: // downstream confirmation, monotonic and bounded by sent bytes
   var rest [streamAckSize-1]byte
   if _,e:=io.ReadFull(c,rest[:]);e!=nil{return}
   wire:=append([]byte{4},rest[:]...)
   s.mu.Lock();upLimit:=s.up;downLimit:=uint64(len(s.downData));prev:=s.downAck;s.mu.Unlock()
   _,newDown,_,_,e:=parseAck(bytes.NewReader(wire),l.token,id,upLimit,downLimit)
   if e!=nil||newDown<prev{return}
   // Simulate a received but uncommitted downstream ACK. The client
   // has already written those bytes to its original SOCKS connection.
   if l.inject(path,"ack-down",newDown){kill();return}
   s.mu.Lock();if newDown>=s.downAck{s.downAck=newDown;s.last=time.Now()};s.mu.Unlock()
  case 5: // true source half-close, not a QUIC path loss
   var dir [1]byte;if _,e:=io.ReadFull(c,dir[:]);e!=nil||dir[0]!=0{return}
   s.mu.Lock();already:=s.eofUp;s.eofUp=true;s.last=time.Now()
   up,down=s.up,s.downAck;eu,ed:=s.eofUp,s.eofDown;s.mu.Unlock()
   if !already{if x,ok:=s.target.(interface{CloseWrite()error});ok{_ =x.CloseWrite()}}
   if e:=writeFull(c,ackPacket(l.token,id,up,down,eu,ed));e!=nil{return}
  default:return
  }
 }
}
func (l *StreamLab) acceptSOCKS(){for{c,e:=l.socks.Accept();if e!=nil{return};l.socksAccepts.Add(1);go l.handleSOCKS(c)}}
func (l *StreamLab) handleSOCKS(local net.Conn){
 defer local.Close()
 _=local.SetDeadline(time.Now().Add(3*time.Second))
 var hdr [2]byte;if _,e:=io.ReadFull(local,hdr[:]);e!=nil||hdr[0]!=5{return}
 methods:=make([]byte,int(hdr[1]));if _,e:=io.ReadFull(local,methods);e!=nil{return}
 haveNoAuth:=false;for _,m:=range methods{if m==0{haveNoAuth=true}}
 if !haveNoAuth{_ =writeFull(local,[]byte{5,255});return}
 if e:=writeFull(local,[]byte{5,0});e!=nil{return}
 var req [4]byte;if _,e:=io.ReadFull(local,req[:]);e!=nil||req[0]!=5||req[1]!=1{return}
 var host string
 switch req[3]{
 case 1: var ip [4]byte;if _,e:=io.ReadFull(local,ip[:]);e!=nil{return};host=net.IP(ip[:]).String()
 case 3: var n [1]byte;if _,e:=io.ReadFull(local,n[:]);e!=nil||n[0]==0{return};b:=make([]byte,int(n[0]));if _,e:=io.ReadFull(local,b);e!=nil{return};host=string(b)
 default:return
 }
 var port [2]byte;if _,e:=io.ReadFull(local,port[:]);e!=nil{return}
 if host!="127.0.0.1"&&host!="localhost"{return}
 target:=net.JoinHostPort(host,fmt.Sprint(binary.BigEndian.Uint16(port[:])))
 var id [16]byte;if _,e:=rand.Read(id[:]);e!=nil{return}
 hop,e:=l.connectHop(l.ctx,"quic",id,target)
 if errors.Is(e,ErrStreamPath){
  // No application bytes were admitted to SOCKS yet. An authenticated,
  // certificate-verified TCP initialization is safe on network QUIC failure.
  hop,e=l.connectHop(l.ctx,"tcp",id,target)
 }
 if e!=nil{return}
 if e:=writeFull(local,[]byte{5,0,0,1,127,0,0,1,0,0});e!=nil{hop.Close();return}
 _=local.SetDeadline(time.Time{})
 _=l.relaySOCKS(local,hop,id,target)
}
func(l *StreamLab) dial(ctx context.Context,path string)(io.ReadWriteCloser,error){
 cfg:=l.tls.Clone();cfg.Certificates=nil;cfg.MinVersion=tls.VersionTLS13
 if cfg.InsecureSkipVerify||cfg.RootCAs==nil{return nil,ErrStreamAuth}
 if path=="quic"{
  cfg.NextProtos=[]string{streamALPN}
  addr:=l.remoteAddr
  if addr==""{addr=l.udp.Addr().String()}
  q,e:=quic.DialAddr(ctx,addr,cfg,nil)
  if e!=nil{
   var cert *tls.CertificateVerificationError
   var unknown x509.UnknownAuthorityError
   var hostname x509.HostnameError
   var invalid x509.CertificateInvalidError
   if errors.As(e,&cert)||errors.As(e,&unknown)||errors.As(e,&hostname)||errors.As(e,&invalid){return nil,fmt.Errorf("%w: %v",ErrStreamAuth,e)}
   return nil,fmt.Errorf("%w: %v",ErrStreamPath,e)
  }
  s,e:=q.OpenStreamSync(ctx);if e!=nil{_ =q.CloseWithError(0,"");return nil,e}
  return &ownedQUIC{Stream:s,connection:q},nil
 }
 if l.failTCP.Load(){return nil,ErrStreamPath}
 d:=tls.Dialer{Config:cfg}
 addr:=l.remoteAddr
 if addr==""{addr=l.tcp.Addr().String()}
 return d.DialContext(ctx,"tcp",addr)
}
type streamHop struct{conn io.ReadWriteCloser;up,down uint64}
func(h *streamHop) Close(){if h!=nil&&h.conn!=nil{_ =h.conn.Close()}}
func (l *StreamLab) connectHop(ctx context.Context,path string,id [16]byte,target string)(*streamHop,error){
 dialCtx,cancel:=context.WithTimeout(ctx,600*time.Millisecond);defer cancel()
 c,e:=l.dial(dialCtx,path);if e!=nil{return nil,e}
 if d,ok:=c.(interface{SetDeadline(time.Time)error});ok{_ =d.SetDeadline(time.Now().Add(7*time.Second))}
 if len(target)>128{c.Close();return nil,ErrStreamAuth}
 h:=make([]byte,19+len(target)+32);h[0]=1;copy(h[1:17],id[:]);binary.BigEndian.PutUint16(h[17:19],uint16(len(target)))
 copy(h[19:],target);p:=streamProof(l.token,id,target);copy(h[19+len(target):],p[:])
 if e=writeFull(c,h);e!=nil{c.Close();return nil,e}
 up,down,_,_,e:=parseAck(c,l.token,id,maxStreamBytes,maxStreamBytes)
 if e!=nil{c.Close();return nil,e}
 l.log(StreamEvent{Path:path,Direction:"both",Ack:up,Sent:down,Name:"attach"})
 return &streamHop{conn:c,up:up,down:down},nil
}
type socksRead struct{buf []byte;err error}
func (l *StreamLab) relaySOCKS(local net.Conn,hop *streamHop,id [16]byte,target string)error{
 defer func(){hop.Close()}()
 ctx,cancel:=context.WithTimeout(l.ctx,6*time.Second);defer cancel()
 // Only one unread 4096-byte chunk is retained, plus a 2MiB downstream
 // duplicate-verification history; the source TCP socket applies backpressure.
 inputs:=make(chan socksRead,1)
 go func(){
  defer close(inputs)
  b:=make([]byte,streamFrameBytes)
  for{n,e:=local.Read(b)
   if n>0{p:=append([]byte(nil),b[:n]...);select{case inputs<-socksRead{buf:p}:case <-ctx.Done():return}}
   if e!=nil{select{case inputs<-socksRead{err:e}:case <-ctx.Done():};return}
  }
 }()
 var pending []byte
 var upAck,upSent,downDelivered uint64
 downHistory:=make([]byte,0,128*1024)
 localEOF:=false;finSent:=false;downEOF:=false;retries:=0
 // Faults only alter transport. Never reissue the SOCKS handshake or dial
 // the target again. The receiver determines both authenticated offsets.
 for{
  if ctx.Err()!=nil{return ErrStreamLimit}
  if upAck>maxStreamBytes||downDelivered>maxStreamBytes{return ErrStreamLimit}
  // Fetch already-received local input without blocking the transport.
  if len(pending)==0&&!localEOF{
   select{case item,ok:=<-inputs:
    if !ok||item.err!=nil{localEOF=true}else{pending=item.buf}
   default:}
  }
  var e error
  if len(pending)>0{
   if upAck+uint64(len(pending))>maxStreamBytes{return ErrStreamLimit}
   if upAck+uint64(len(pending))>upSent{upSent=upAck+uint64(len(pending))}
   e=writeData(hop.conn,0,upAck,pending)
   if e==nil{
    var next uint64;next,_,_,_,e=parseAck(hop.conn,l.token,id,upSent,maxStreamBytes)
    if e==nil{
     if next<upAck||next>upSent{return ErrStreamAuth}
     trim:=int(next-upAck);if trim>len(pending){return ErrStreamAuth}
     pending=pending[trim:];upAck=next
     l.log(StreamEvent{Direction:"up",Path:"active",Ack:upAck,Name:"confirm"})
     continue
    }
   }
  }else if localEOF&&!finSent{
   e=writeFull(hop.conn,[]byte{5,0})
   if e==nil{_,_,_,_,e=parseAck(hop.conn,l.token,id,upSent,maxStreamBytes)}
   if e==nil{finSent=true;continue}
  }else{
   e=writeFull(hop.conn,[]byte{6})
   if e==nil{
    var op [1]byte;_,e=io.ReadFull(hop.conn,op[:])
    if e==nil{switch op[0]{
    case 7: // target has no data this polling tick
     if downEOF&&localEOF{return nil}
     continue
    case 5:
     var d [1]byte;_,e=io.ReadFull(hop.conn,d[:])
     if e==nil&&d[0]==1{
      if !downEOF{
       downEOF=true
       if x,ok:=local.(interface{CloseWrite()error});ok{_ =x.CloseWrite()}
      }
      if localEOF{return nil}
      continue
     }
     if e==nil{e=ErrStreamAuth}
    case 2:
     var d byte;var off uint64;var p []byte
     d,off,p,e=readFrameTail(hop.conn)
     if e==nil{
      if d!=1||off>downDelivered||off+uint64(len(p))>maxStreamBytes{return ErrStreamAuth}
      duplicate:=uint64(0)
      if off<downDelivered{
       duplicate=downDelivered-off
       if duplicate>uint64(len(p)){duplicate=uint64(len(p))}
       if !bytes.Equal(downHistory[off:off+duplicate],p[:duplicate]){return ErrStreamAuth}
       l.duplicateBytes.Add(duplicate)
       l.log(StreamEvent{Direction:"down",Path:"active",Ack:downDelivered,Sent:duplicate,Name:"duplicate-suppressed"})
      }
      newData:=p[duplicate:]
      if len(newData)>0{
       if e=writeFull(local,newData);e!=nil{return e}
       downHistory=append(downHistory,newData...)
       downDelivered+=uint64(len(newData))
      }
      ack:=ackPacket(l.token,id,upAck,downDelivered,finSent,downEOF)
      e=writeFull(hop.conn,ack)
      if e==nil{
       l.log(StreamEvent{Direction:"down",Path:"active",Ack:downDelivered,Name:"confirm"})
       continue
      }
     }
    default:e=ErrStreamAuth
    }}
   }
  }
  if errors.Is(e,ErrStreamAuth){return e}
  if retries>=maxStreamRetries{return ErrStreamLimit}
  retries++
  hop.Close()
  next,er:=l.connectHop(ctx,"tcp",id,target);if er!=nil{return er}
  if next.up<upAck||next.up>upSent||next.down>downDelivered{next.Close();return ErrStreamAuth}
  if next.up>upAck{
   n:=int(next.up-upAck)
   if n>len(pending){next.Close();return ErrStreamAuth}
   pending=pending[n:]
  }
  upAck=next.up
  hop=next
  l.log(StreamEvent{Direction:"both",Path:"tcp",Ack:upAck,Sent:downDelivered,Retry:retries,Name:"resume"})
 }
}
