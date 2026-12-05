package core

import (
 "context"
 "crypto/x509"
 "encoding/json"
 "errors"
 "net"
 "strconv"
 "strings"
 "time"
 hy "github.com/apernet/hysteria/core/v2/client"
 "github.com/apernet/hysteria/extras/v2/transport/udphop"
 hyerr "github.com/apernet/hysteria/core/v2/errors"
)

// FailureCode deliberately never returns the raw error (which may contain a target or secret).
func FailureCode(err error) string {
 if err==nil{return "ok"}
 var auth hyerr.AuthError
 if errors.As(err,&auth){return "auth"}
 var ne net.Error
 if errors.Is(err,context.DeadlineExceeded)||errors.As(err,&ne)&&ne.Timeout(){return "timeout"}
 s:=strings.ToLower(err.Error())
 switch {
 case strings.Contains(s,"timeout")||strings.Contains(s,"deadline")||strings.Contains(s,"no recent network activity"):return "timeout"
 case strings.Contains(s,"x509")||strings.Contains(s,"certificate")||strings.Contains(s,"tls")||strings.Contains(s,"ca pem"):return "tls"
 case strings.Contains(s,"auth"):return "auth"
 case strings.Contains(s,"invalid node")||strings.Contains(s,"invalid role"):return "config"
 default:return "unreachable"
 }
}

type timedFactory struct { ctx context.Context }
type timedHopFactory struct { ctx context.Context; addr *udphop.UDPHopAddr }
func (f timedFactory) New(net.Addr)(net.PacketConn,error){
 if err:=f.ctx.Err();err!=nil{return nil,err}
 c,err:=net.ListenPacket("udp",":0");if err!=nil{return nil,err}
 // Close the actual socket at the overall deadline, not just the UI wait.
 context.AfterFunc(f.ctx,func(){_ = c.Close()})
 return c,nil
}

// ProbeMain performs a real authenticated HY2 stream handshake on this node's
// own route. It closes the stream before sending any target request or payload.
func ProbeMain(raw string,limit time.Duration)(time.Duration,string){
 var n Node
 if json.Unmarshal([]byte(raw),&n)!=nil||!ValidID(n.ID)||n.Host==""||n.Port<1||n.Port>65535||len(n.Auth)<16{return 0,"config"}
 ctx,cancel:=context.WithTimeout(context.Background(),limit);defer cancel()
 start:=time.Now()
 ips,err:=net.DefaultResolver.LookupIPAddr(ctx,n.Host)
 if err!=nil||len(ips)==0{if ctx.Err()!=nil{return 0,"timeout"};return 0,"unreachable"}
 var serverAddr net.Addr
 var factory hy.ConnFactory
 if n.Hop!="" {
  hopAddr,e:=udphop.ResolveUDPHopAddr(net.JoinHostPort(n.Host,n.Hop));if e!=nil{return 0,"config"}
  serverAddr=hopAddr;factory=timedHopFactory{ctx,hopAddr}
 } else {
  serverAddr=&net.UDPAddr{IP:ips[0].IP,Port:n.Port,Zone:ips[0].Zone};factory=timedFactory{ctx}
 }
 sni:=n.SNI;if sni==""{sni=n.Host}
 cfg:=&hy.Config{Auth:n.Auth,ServerAddr:serverAddr,ConnFactory:factory,TLSConfig:hy.TLSConfig{ServerName:sni},QUICConfig:hy.QUICConfig{MaxIdleTimeout:4*time.Second}}
 if n.CA!=""{pool,e:=x509.SystemCertPool();if e!=nil||pool==nil{pool=x509.NewCertPool()};if !pool.AppendCertsFromPEM([]byte(n.CA)){return 0,"tls"};cfg.TLSConfig.RootCAs=pool}
 c,_,err:=hy.NewClient(cfg);if c!=nil{defer c.Close()}
 if ctx.Err()!=nil{return 0,"timeout"}
 if err!=nil{return 0,FailureCode(err)}
 // Opening the node's own route forces QUIC/TLS and Hysteria authentication.
 // Do not send a Hello or destination: this is node latency, not end-to-end.
 stream,err:=c.TCP(Route(n.ID))
 if err!=nil{return 0,FailureCode(err)}
 _=stream.Close()
 if ctx.Err()!=nil{return 0,"timeout"}
 return time.Since(start),"ok"
}
func (f timedHopFactory) New(net.Addr)(net.PacketConn,error){
 if err:=f.ctx.Err();err!=nil{return nil,err}
 c,err:=udphop.NewUDPHopPacketConn(f.addr,udphop.HopIntervalConfig{Min:30*time.Second,Max:30*time.Second},func()(net.PacketConn,error){
  p,e:=net.ListenPacket("udp",":0");if e==nil{context.AfterFunc(f.ctx,func(){_ = p.Close()})};return p,e
 })
 if err==nil{context.AfterFunc(f.ctx,func(){_ = c.Close()})}
 return c,err
}
func ProbeResult(raw string,limit time.Duration)string{
 d,code:=ProbeMain(raw,limit);if code!="ok"{return code};ms:=d.Milliseconds();if ms<1{ms=1};return "ok:"+strconv.FormatInt(ms,10)
}
