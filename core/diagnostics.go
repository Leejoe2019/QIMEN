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
func (f timedFactory) New(net.Addr)(net.PacketConn,error){
 if err:=f.ctx.Err();err!=nil{return nil,err}
 c,err:=net.ListenPacket("udp",":0");if err!=nil{return nil,err}
 // Close the actual socket at the overall deadline, not just the UI wait.
 context.AfterFunc(f.ctx,func(){_ = c.Close()})
 return c,nil
}

// ProbeMain performs only an authenticated HY2 handshake on the configured main
// port, no target requests, no traffic mirroring, no fallback or retries.
func ProbeMain(raw string,limit time.Duration)(time.Duration,string){
 var n Node
 if json.Unmarshal([]byte(raw),&n)!=nil||!ValidID(n.ID)||n.Host==""||n.Port<1||n.Port>65535||len(n.Auth)<16{return 0,"config"}
 ctx,cancel:=context.WithTimeout(context.Background(),limit);defer cancel()
 start:=time.Now()
 ips,err:=net.DefaultResolver.LookupIPAddr(ctx,n.Host)
 if err!=nil||len(ips)==0{if ctx.Err()!=nil{return 0,"timeout"};return 0,"unreachable"}
 a:=&net.UDPAddr{IP:ips[0].IP,Port:n.Port,Zone:ips[0].Zone}
 sni:=n.SNI;if sni==""{sni=n.Host}
 cfg:=&hy.Config{Auth:n.Auth,ServerAddr:a,ConnFactory:timedFactory{ctx},TLSConfig:hy.TLSConfig{ServerName:sni},QUICConfig:hy.QUICConfig{MaxIdleTimeout:4*time.Second}}
 if n.CA!=""{pool,e:=x509.SystemCertPool();if e!=nil||pool==nil{pool=x509.NewCertPool()};if !pool.AppendCertsFromPEM([]byte(n.CA)){return 0,"tls"};cfg.TLSConfig.RootCAs=pool}
 c,_,err:=hy.NewClient(cfg);if c!=nil{defer c.Close()}
 if ctx.Err()!=nil{return 0,"timeout"}
 if err!=nil{return 0,FailureCode(err)}
 return time.Since(start),"ok"
}
func ProbeResult(raw string,limit time.Duration)string{
 d,code:=ProbeMain(raw,limit);if code!="ok"{return code};ms:=d.Milliseconds();if ms<1{ms=1};return "ok:"+strconv.FormatInt(ms,10)
}
