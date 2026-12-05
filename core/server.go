package core

import (
 "crypto/subtle"
 "crypto/tls"
 "encoding/hex"
 "errors"
 "fmt"
 "io"
 "net"
 "strconv"
 "sync"
 "time"
 hy "github.com/apernet/hysteria/core/v2/server"
)

type auth string
func(a auth)Authenticate(_ net.Addr,s string,_ uint64)(bool,string){return subtle.ConstantTimeCompare([]byte(a),[]byte(s))==1,"qimen"}

type session struct {
 target string
 ready chan struct{}
 conn net.Conn
 err error
 mu sync.Mutex
 order Ordered
 primary bool
 closed bool
 closedAt time.Time
}
func(s *session)close(){
 s.mu.Lock();defer s.mu.Unlock()
 if !s.closed{s.closed=true;s.closedAt=time.Now();if s.conn!=nil{_ = s.conn.Close()}}
}
type outbound struct{cfg ServerConfig;mu sync.Mutex;sessions map[string]*session;peers map[string]Node}
func(o *outbound)TCP(addr string)(net.Conn,error){
 if addr==Route(o.cfg.ID){a,b:=net.Pipe();go o.handle(b);return a,nil}
 for id,n:=range o.peers{if addr==Route(id){c,e:=DialNode(n);if e!=nil{return nil,e};p,e:=c.TCP(addr);if e!=nil{_ = c.Close();return nil,e};return &owned{Conn:p,closeClient:c.Close},nil}}
 return nil,errors.New("unknown exit route")
}
type owned struct{net.Conn;closeClient func()error}
func(c *owned)Close()error{e:=c.Conn.Close();_ = c.closeClient();return e}
func(o *outbound)UDP(string)(hy.UDPConn,error){return nil,errors.New("UDP disabled")}
func(o *outbound)CheckUDP(string)error{return errors.New("UDP disabled")}
func dialTarget(target string,private bool)(net.Conn,error){
 host,port,e:=net.SplitHostPort(target);if e!=nil{return nil,e}
 p,e:=strconv.Atoi(port);if e!=nil||p<1||p>65535{return nil,errors.New("bad port")}
 ips,e:=net.LookupIP(host);if e!=nil{return nil,e}
 for _,ip:=range ips{
  if !private&&(ip.IsPrivate()||ip.IsLoopback()||ip.IsUnspecified()||ip.IsLinkLocalUnicast()||ip.IsMulticast()||!ip.IsGlobalUnicast()){continue}
  return net.DialTimeout("tcp",net.JoinHostPort(ip.String(),port),8*time.Second)
 }
 return nil,errors.New("target not permitted")
}
func(o *outbound)get(h Hello)(*session,error){
 id,e:=hex.DecodeString(h.ID);if e!=nil||len(id)!=16{return nil,errors.New("invalid session id")}
 o.mu.Lock()
 now:=time.Now()
 for key,old:=range o.sessions{
  old.mu.Lock();expired:=old.closed&&!old.closedAt.IsZero()&&now.Sub(old.closedAt)>30*time.Minute
  old.mu.Unlock()
  if expired{delete(o.sessions,key)}
 }
 if s:=o.sessions[h.ID];s!=nil{
  o.mu.Unlock();<-s.ready
  if s.target!=h.Target{return nil,errors.New("session target mismatch")}
  return s,s.err
 }
 if len(o.sessions)>=4096{o.mu.Unlock();return nil,errors.New("session limit")}
 s:=&session{target:h.Target,ready:make(chan struct{})}
 o.sessions[h.ID]=s
 o.mu.Unlock()
 s.conn,s.err=dialTarget(h.Target,o.cfg.AllowPrivate)
 if s.err!=nil{s.closed=true;s.closedAt=time.Now()}
 close(s.ready)
 return s,s.err
}
func(o *outbound)handle(p net.Conn){
 defer p.Close()
 _=p.SetDeadline(time.Now().Add(15*time.Second))
 h,e:=ReadHello(p);if e!=nil{return}
 s,e:=o.get(h);if e!=nil{return}
 s.mu.Lock()
 if s.closed{s.mu.Unlock();return}
 primary:=!s.primary;if primary{s.primary=true}
 s.mu.Unlock()
 role:=byte(0);if primary{role=1}
 if e=WriteAll(p,[]byte{role});e!=nil{if primary{s.close()};return}
 _=p.SetDeadline(time.Time{})
 if primary{
  defer s.close()
  go func(){_,_=io.Copy(p,s.conn);_ = p.Close();s.close()}()
 }
 for {
  _=p.SetReadDeadline(time.Now().Add(5*time.Minute))
  f,e:=ReadFrame(p);if e!=nil{return}
  s.mu.Lock()
  if s.closed{s.mu.Unlock();return}
  e=s.order.Push(f,func(b []byte)error{
   if len(b)==0{if tcp,ok:=s.conn.(*net.TCPConn);ok{return tcp.CloseWrite()};return nil}
   _=s.conn.SetWriteDeadline(time.Now().Add(30*time.Second))
   return WriteAll(s.conn,b)
  })
  s.mu.Unlock()
  if e!=nil{return}
 }
}
func Serve(cfg ServerConfig)(hy.Server,error){
 if !ValidID(cfg.ID)||len(cfg.Auth)<16{return nil,errors.New("invalid server id/auth")}
 cert,e:=tls.X509KeyPair([]byte(cfg.Cert),[]byte(cfg.Key));if e!=nil{return nil,e}
 o:=&outbound{cfg:cfg,sessions:make(map[string]*session),peers:make(map[string]Node)}
 for _,n:=range cfg.Peers{if e=n.Validate();e!=nil{return nil,e};if n.ID==cfg.ID||o.peers[n.ID].ID!=""{return nil,fmt.Errorf("duplicate peer %s",n.ID)};o.peers[n.ID]=n}
 p,e:=net.ListenPacket("udp",cfg.Listen);if e!=nil{return nil,e}
 srv,e:=hy.NewServer(&hy.Config{Conn:p,TLSConfig:hy.TLSConfig{Certificates:[]tls.Certificate{cert}},Authenticator:auth(cfg.Auth),Outbound:o,DisableUDP:true})
 if e!=nil{_ = p.Close()}
 return srv,e
}
