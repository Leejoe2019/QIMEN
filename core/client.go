package core
import(
 "crypto/rand"
 "encoding/hex"
 "errors"
 "io"
 "net"
 "sync"
 "time"
)
type path struct{q chan Frame;stop chan struct{};once sync.Once}
func(p *path)close(){p.once.Do(func(){close(p.stop)})}
// Open mirrors the upload to all configured paths, including the direct exit.
// Exactly one path carries the downstream in this prototype.
func Open(cfg ClientConfig,target string)(net.Conn,error){
 var id [16]byte;if _,e:=rand.Read(id[:]);e!=nil{return nil,e}
 hello:=Hello{hex.EncodeToString(id[:]),target}
 a,b:=net.Pipe();done:=make(chan struct{});var once sync.Once
 finish:=func(){once.Do(func(){close(done);b.Close()})}
 nodes:=append(append([]Node{},cfg.Relays...),cfg.Exit)
 paths:=make([]*path,len(nodes));ready:=make(chan error,len(nodes))
 for i,n:=range nodes{
 p:=&path{q:make(chan Frame,64),stop:make(chan struct{})};paths[i]=p
 go func(n Node,p *path){
 defer p.close()
 c,e:=DialNode(n);if e!=nil{ready<-e;return};defer c.Close()
 s,e:=c.TCP(Route(cfg.Exit.ID));if e!=nil{ready<-e;return};defer s.Close()
 go func(){select{case<-done:s.Close();case<-p.stop:s.Close()}}()
 s.SetDeadline(time.Now().Add(15*time.Second))
 if e=WriteHello(s,hello);e!=nil{ready<-e;return}
 var role [1]byte;if _,e=io.ReadFull(s,role[:]);e!=nil{ready<-e;return}
 s.SetDeadline(time.Time{})
 if role[0]==1{
 ready<-nil
 go func(){_,_=io.Copy(b,s);finish()}()
 }else if role[0]==0{ready<-errors.New("secondary")}else{ready<-errors.New("invalid role");return}
 for{select{case<-done:return;case<-p.stop:return;case f:=<-p.q:s.SetWriteDeadline(time.Now().Add(10*time.Second));if e=WriteFrame(s,f);e!=nil{if role[0]==1{finish()};return}}}
 }(n,p)
 }
 timer:=time.NewTimer(20*time.Second);defer timer.Stop()
 ok:=false
 for i:=0;i<len(nodes)&&!ok;i++{select{case e:=<-ready:ok=e==nil;case<-timer.C:finish();a.Close();return nil,errors.New("no usable exit path")}}
 if !ok{finish();a.Close();return nil,errors.New("all paths failed")}
 go func(){
 defer finish();buf:=make([]byte,Chunk);var seq uint64
 for{n,e:=b.Read(buf);if n>0{f:=Frame{seq,append([]byte(nil),buf[:n]...)};seq++
 live:=0;for _,p:=range paths{select{case<-p.stop:continue;default:};select{case p.q<-f:live++;default:p.close()}};if live==0{return}}
 if e!=nil{return}
 }
 }()
 return a,nil
}
