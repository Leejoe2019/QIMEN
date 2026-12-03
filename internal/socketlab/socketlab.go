package socketlab

import (
 "bytes"
 "context"
 "crypto/sha256"
 "crypto/tls"
 "encoding/binary"
 "errors"
 "fmt"
 "io"
 "sort"
 "sync"
 "time"

 quic "github.com/quic-go/quic-go"
)

const (
 FrameBytes=1024
 MaxPayloadBytes=256*1024
 MaxFrames=MaxPayloadBytes/FrameBytes
 MaxExtraBytes=MaxPayloadBytes
 MaxBufferedFrames=MaxFrames
 alpn="qimen-socketlab-v1"
)
var errTooLarge=errors.New("socketlab maximum payload exceeded")

type Frame struct {
 Session [16]byte
 Seq uint32
 Total uint32
 Data []byte
}
type Record struct {
 Completed bool
 Bytes int
 Hash string
 ExtraBytes int
 SentBytes int
 RecoveryMS int64
 DuplicateFrames int
 OutOfOrder int
 PeakBuffer int
}
func Encode(f Frame) ([]byte,error){
 if len(f.Data)>FrameBytes||f.Total==0||f.Total>MaxFrames||f.Seq>=f.Total{return nil,errors.New("invalid frame")}
 b:=make([]byte,26+len(f.Data))
 copy(b[:16],f.Session[:])
 binary.BigEndian.PutUint32(b[16:20],f.Seq)
 binary.BigEndian.PutUint32(b[20:24],f.Total)
 binary.BigEndian.PutUint16(b[24:26],uint16(len(f.Data)))
 copy(b[26:],f.Data)
 return b,nil
}
func Decode(b []byte)(Frame,error){
 var f Frame
 if len(b)<26{return f,io.ErrUnexpectedEOF}
 copy(f.Session[:],b[:16])
 f.Seq=binary.BigEndian.Uint32(b[16:20])
 f.Total=binary.BigEndian.Uint32(b[20:24])
 n:=int(binary.BigEndian.Uint16(b[24:26]))
 if n>FrameBytes||n+26!=len(b)||f.Total==0||f.Total>MaxFrames||f.Seq>=f.Total{return f,errors.New("invalid frame bounds")}
 f.Data=append([]byte(nil),b[26:]...)
 return f,nil
}
func split(session [16]byte,payload []byte)([]Frame,error){
 if len(payload)==0||len(payload)>MaxPayloadBytes{return nil,errTooLarge}
 total:=(len(payload)+FrameBytes-1)/FrameBytes
 frames:=make([]Frame,0,total)
 for i:=0;i<total;i++{
  end:=(i+1)*FrameBytes
  if end>len(payload){end=len(payload)}
  frames=append(frames,Frame{Session:session,Seq:uint32(i),Total:uint32(total),Data:append([]byte(nil),payload[i*FrameBytes:end]...)})
 }
 return frames,nil
}
// Receiver accepts only a named session. Frames from another session are
// rejected; duplicates never enter its deliver-once byte stream.
type Receiver struct {
 ID [16]byte
 mu sync.Mutex
 frames map[uint32][]byte
 total uint32
 bytes int
 dup int
 outOfOrder int
 peak int
 next uint32
}
func (r *Receiver) Add(f Frame)error{
 r.mu.Lock();defer r.mu.Unlock()
 if f.Session!=r.ID{return errors.New("session mismatch")}
 if f.Total==0||f.Total>MaxFrames||f.Seq>=f.Total||len(f.Data)>FrameBytes{return errors.New("invalid frame")}
 if r.total==0 {r.total=f.Total;r.frames=make(map[uint32][]byte)}
 if r.total!=f.Total{return errors.New("frame count mismatch")}
 if old,ok:=r.frames[f.Seq];ok{
  if !bytes.Equal(old,f.Data){return errors.New("conflicting duplicate frame")}
  r.dup++
  return nil
 }
 if len(r.frames)>=MaxBufferedFrames{return errors.New("receiver bounded frame cap")}
 if r.bytes+len(f.Data)>MaxPayloadBytes{return errTooLarge}
 if f.Seq!=r.next {r.outOfOrder++}
 r.frames[f.Seq]=append([]byte(nil),f.Data...)
 r.bytes+=len(f.Data)
 for r.next<r.total{if _,ok:=r.frames[r.next];!ok{break};r.next++}
 if len(r.frames)>r.peak{r.peak=len(r.frames)}
 return nil
}
func (r *Receiver) Result()(Record,[]byte){
 r.mu.Lock();defer r.mu.Unlock()
 out:=Record{Completed:r.total>0&&uint32(len(r.frames))==r.total,Bytes:r.bytes,DuplicateFrames:r.dup,OutOfOrder:r.outOfOrder,PeakBuffer:r.peak}
 if !out.Completed{return out,nil}
 data:=make([]byte,0,r.bytes)
 for i:=uint32(0);i<r.total;i++{data=append(data,r.frames[i]...)}
 h:=sha256.Sum256(data)
 out.Hash=fmt.Sprintf("%x",h)
 return out,data
}
type Link struct {
 Name string
 Address string
 Dial func(context.Context)(io.ReadWriteCloser,error)
 Stop func()
}
type Config struct {
 TLS *tls.Config
 Token [16]byte
}
// NewLoopbackLinks creates two *real* secure local sockets. A framing
// header contains the session ID; it is not part of the QIMEN proxy protocol.
func NewLoopbackLinks(ctx context.Context,cfg Config,receive func(Frame)) ([]Link,error){
 if cfg.TLS==nil||len(cfg.TLS.Certificates)==0 {return nil,errors.New("server certificate required")}
 tcp,err:=tls.Listen("tcp","127.0.0.1:0",cfg.TLS)
 if err!=nil{return nil,err}
 qc:=cfg.TLS.Clone()
 qc.MinVersion=tls.VersionTLS13;qc.NextProtos=[]string{alpn}
 udp,err:=quic.ListenAddr("127.0.0.1:0",qc,&quic.Config{MaxIdleTimeout:2*time.Second})
 if err!=nil{tcp.Close();return nil,err}
 var stopOnce sync.Once
 stop:=func(){stopOnce.Do(func(){_ =tcp.Close();_ =udp.Close()})}
 go func(){<-ctx.Done();stop()}()
 serve:=func(c io.ReadWriteCloser){
  defer c.Close()
  var token [16]byte
  if _,e:=io.ReadFull(c,token[:]);e!=nil||token!=cfg.Token{return}
  for {
   var size [2]byte
   if _,e:=io.ReadFull(c,size[:]);e!=nil{return}
   n:=int(binary.BigEndian.Uint16(size[:]))
   if n==0{_,_=c.Write([]byte{1});return}
   if n<26||n>26+FrameBytes{return}
   raw:=make([]byte,n)
   if _,e:=io.ReadFull(c,raw);e!=nil{return}
   f,e:=Decode(raw)
   if e==nil{receive(f)}
  }
 }
 go func(){for {c,e:=tcp.Accept();if e!=nil{return};go serve(c)}}()
 go func(){for {connection,e:=udp.Accept(ctx);if e!=nil{return};go func(q quic.Connection){
  defer q.CloseWithError(0,"")
  for {stream,e:=q.AcceptStream(ctx);if e!=nil{return};go serve(stream)}
 }(connection)}}()
 clientTLS:=cfg.TLS.Clone()
 clientTLS.Certificates=nil
 clientTLS.NextProtos=nil
 if clientTLS.InsecureSkipVerify{return nil,errors.New("verification disabled")}
 clientQUIC:=clientTLS.Clone();clientQUIC.NextProtos=[]string{alpn}
 tcpLink:=Link{Name:"tls-tcp",Address:tcp.Addr().String(),Stop:stop}
 tcpLink.Dial=func(ctx context.Context)(io.ReadWriteCloser,error){
  d:=&tls.Dialer{Config:clientTLS}
  c,e:=d.DialContext(ctx,"tcp",tcpLink.Address);if e!=nil{return nil,e}
  if _,e=c.Write(cfg.Token[:]);e!=nil{c.Close();return nil,e}
  return c,nil
 }
 quicLink:=Link{Name:"quic",Address:udp.Addr().String(),Stop:stop}
 quicLink.Dial=func(ctx context.Context)(io.ReadWriteCloser,error){
  q,e:=quic.DialAddr(ctx,quicLink.Address,clientQUIC,nil);if e!=nil{return nil,e}
  st,e:=q.OpenStreamSync(ctx);if e!=nil{q.CloseWithError(0,"");return nil,e}
  if _,e=st.Write(cfg.Token[:]);e!=nil{st.Close();q.CloseWithError(0,"");return nil,e}
  return &ownedQUIC{Stream:st,connection:q},nil
 }
 return []Link{quicLink,tcpLink},nil
}
type ownedQUIC struct {quic.Stream;connection quic.Connection}
func (o *ownedQUIC) Close()error{_ =o.Stream.Close();return o.connection.CloseWithError(0,"")}
// FinishSession confirms all preceding frames were admitted by the peer's
// TLS/QUIC stream handler before the sender closes its transport.
func FinishSession(c io.ReadWriter)(error){
 var marker [2]byte
 // The zero-length frame is a protocol-level flush/ACK request.
 if _,err:=c.Write(marker[:]);err!=nil{return err}
 var ack [1]byte
 if _,err:=io.ReadFull(c,ack[:]);err!=nil{return err}
 if ack[0]!=1{return errors.New("receiver did not acknowledge stream")}
 return nil
}
func SendFrame(w io.Writer,f Frame)(int,error){
 b,e:=Encode(f);if e!=nil{return 0,e}
 if len(b)>65535{return 0,errTooLarge}
 var size [2]byte
 binary.BigEndian.PutUint16(size[:],uint16(len(b)))
 n,e:=w.Write(append(size[:],b...))
 if n!=len(b)+2 && e==nil{e=io.ErrShortWrite}
 return n,e
}
// Experiment is synchronous to bound total outstanding bytes. The higher
// layer decides whether retries and duplicates are allowed.
type Experiment struct {
 Frames []Frame
 Receiver *Receiver
 Paths []Link
 Counter int
 Extra int
 Begin time.Time
}
func (e *Experiment) Send(ctx context.Context,path int,f Frame)(int,error){
 if path<0||path>=len(e.Paths){return 0,errors.New("path out of bounds")}
 c,err:=e.Paths[path].Dial(ctx)
 if err!=nil{return 0,err}
 defer c.Close()
 n,err:=SendFrame(c,f)
 e.Counter+=n
 return n,err
}
func (e *Experiment) Finish(expected []byte)(Record,error){
 result,got:=e.Receiver.Result()
 result.SentBytes=e.Counter
 result.ExtraBytes=e.Extra
 if !result.Completed{return result,errors.New("incomplete")}
 if !bytes.Equal(expected,got){return result,errors.New("payload corruption")}
 return result,nil
}
func SortedSeqs(frames []Frame)[]Frame{
 out:=append([]Frame(nil),frames...)
 sort.Slice(out,func(i,j int)bool{return out[i].Seq<out[j].Seq})
 return out
}
