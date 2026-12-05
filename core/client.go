package core

import (
 "crypto/rand"
 "encoding/hex"
 "errors"
 "io"
 "net"
 "sync"
 "time"
)

type path struct { q chan Frame; stop chan struct{}; once sync.Once }
func (p *path) close() { p.once.Do(func(){ close(p.stop) }) }

// Open mirrors only to the configured relay nodes. The selected exit is fixed
// in the Hello and is never inferred from whichever relay wins the race.
// If no relay is configured, direct-to-exit is allowed as a bootstrap mode.
func Open(cfg ClientConfig,target string)(net.Conn,error) {
 var id [16]byte
 if _,e:=rand.Read(id[:]);e!=nil{return nil,e}
 hello:=Hello{hex.EncodeToString(id[:]),target}
 a,b:=net.Pipe()
 done:=make(chan struct{})
 var once sync.Once
 finish:=func(){once.Do(func(){close(done);_ = b.Close()})}
 report:=func(id,phase string,e error){if cfg.Report!=nil{cfg.Report(id,phase,FailureCode(e))}}
 nodes:=append([]Node{},cfg.Relays...)
 if len(nodes)==0 { nodes=append(nodes,cfg.Exit) }
 paths:=make([]*path,len(nodes))
 ready:=make(chan error,len(nodes))
 for i,n:=range nodes {
  p:=&path{q:make(chan Frame,64),stop:make(chan struct{})}
  paths[i]=p
  go func(n Node,p *path) {
   defer p.close()
   c,e:=DialNode(n);if e!=nil{report(n.ID,"node-auth",e);ready<-e;return};defer c.Close()
   s,e:=c.TCP(Route(cfg.Exit.ID));if e!=nil{report(n.ID,"relay-route",e);report(cfg.Exit.ID,"exit-route",e);ready<-e;return};defer s.Close()
   go func(){select{case <-done:_=s.Close();case <-p.stop:_=s.Close()}}()
   _=s.SetDeadline(time.Now().Add(15*time.Second))
   if e=WriteHello(s,hello);e!=nil{report(n.ID,"relay-route",e);ready<-e;return}
   var role [1]byte
   if _,e=io.ReadFull(s,role[:]);e!=nil{report(cfg.Exit.ID,"exit-route",e);ready<-e;return}
   _=s.SetDeadline(time.Time{})
   if role[0]==1 {
    ready<-nil
    go func(){_,_=io.Copy(b,s);finish()}()
   } else if role[0]==0 { ready<-errors.New("secondary") } else { report(cfg.Exit.ID,"exit-route",errors.New("invalid role"));ready<-errors.New("invalid role");return }
   for {
    select {
    case <-done:return
    case <-p.stop:return
    case f:=<-p.q:
     _=s.SetWriteDeadline(time.Now().Add(10*time.Second))
     if e=WriteFrame(s,f);e!=nil { report(n.ID,"relay-route",e);if role[0]==1 { finish() };return }
    }
   }
  }(n,p)
 }
 timer:=time.NewTimer(20*time.Second);defer timer.Stop()
 ok:=false
 for i:=0;i<len(nodes)&&!ok;i++ {
  select {
  case e:=<-ready:ok=e==nil
  case <-timer.C:if cfg.Report!=nil{cfg.Report(cfg.Exit.ID,"exit-route","timeout")};finish();_ = a.Close();return nil,errors.New("no usable relay path")
  }
 }
 if !ok { if cfg.Report!=nil{cfg.Report(cfg.Exit.ID,"exit-route","unreachable")};finish();_ = a.Close();return nil,errors.New("all relay paths failed") }
 go func(){
  defer finish()
  buf:=make([]byte,Chunk)
  var seq uint64
  for {
   n,e:=b.Read(buf)
   if n>0 {
    f:=Frame{seq,append([]byte(nil),buf[:n]...)};seq++
    live:=0
    for _,p:=range paths {
     select{case <-p.stop:continue;default:}
     select{case p.q<-f:live++;default:p.close()}
    }
    if live==0{return}
   }
   if e!=nil{return}
  }
 }()
 return a,nil
}
