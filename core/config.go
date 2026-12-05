package core

import (
 "crypto/x509"
 "encoding/json"
 "errors"
 "fmt"
 "net"
 "regexp"
 "strconv"
 "time"
 hy "github.com/apernet/hysteria/core/v2/client"
 "github.com/apernet/hysteria/extras/v2/transport/udphop"
)

type Node struct {
 ID string `json:"id"`
 Host string `json:"host"`
 Port int `json:"port"`
 Hop string `json:"hop"`
 Auth string `json:"auth"`
 SNI string `json:"sni"`
 CA string `json:"ca"`
}
type ClientConfig struct {
 Relays []Node `json:"relays"`
 Exit Node `json:"exit"`
 Report func(node,phase,reason string) `json:"-"`
}
type ServerConfig struct {
 ID string `json:"id"`
 Listen string `json:"listen"`
 Hop string `json:"hop"`
 Auth string `json:"auth"`
 Cert string `json:"cert"`
 Key string `json:"key"`
 Peers []Node `json:"peers"`
 AllowPrivate bool `json:"allow_private"`
}
var idRE=regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,31}$")
func ValidID(s string)bool{return idRE.MatchString(s)}
func (n Node) Validate()error{
 if !ValidID(n.ID)||n.Host==""||n.Port<1||n.Port>65535||len(n.Auth)<16 {return errors.New("invalid node id/host/port/auth (auth >=16 characters)")}
 if n.Hop!="" {if _,err:=udphop.ResolveUDPHopAddr(net.JoinHostPort(n.Host,n.Hop));err!=nil{return err}}
 return nil
}
func ParseClient(s string)(ClientConfig,error){
 var c ClientConfig
 if e:=json.Unmarshal([]byte(s),&c);e!=nil{return c,e}
 if e:=c.Exit.Validate();e!=nil{return c,e}
 if len(c.Relays)>16{return c,errors.New("maximum 16 relays")}
 seen:=map[string]bool{}
 for _,n:=range c.Relays {if e:=n.Validate();e!=nil{return c,e};if seen[n.ID]||n.ID==c.Exit.ID{return c,errors.New("duplicate node")};seen[n.ID]=true}
 return c,nil
}
type factory struct{addr *udphop.UDPHopAddr}
func(f factory)New(net.Addr)(net.PacketConn,error){
 return udphop.NewUDPHopPacketConn(f.addr,udphop.HopIntervalConfig{Min:30*time.Second,Max:30*time.Second},func()(net.PacketConn,error){return net.ListenPacket("udp",":0")})
}
func DialNode(n Node)(hy.Client,error){
 if err:=n.Validate();err!=nil{return nil,err}
 sni:=n.SNI;if sni==""{sni=n.Host}
 cfg:=&hy.Config{Auth:n.Auth,TLSConfig:hy.TLSConfig{ServerName:sni},QUICConfig:hy.QUICConfig{MaxIdleTimeout:30*time.Second,KeepAlivePeriod:10*time.Second}}
 if n.CA!=""{pool,err:=x509.SystemCertPool();if err!=nil||pool==nil{pool=x509.NewCertPool()};if !pool.AppendCertsFromPEM([]byte(n.CA)){return nil,errors.New("invalid CA PEM")};cfg.TLSConfig.RootCAs=pool}
 if n.Hop!=""{a,err:=udphop.ResolveUDPHopAddr(net.JoinHostPort(n.Host,n.Hop));if err!=nil{return nil,err};cfg.ServerAddr=a;cfg.ConnFactory=factory{a}}else{a,err:=net.ResolveUDPAddr("udp",net.JoinHostPort(n.Host,strconv.Itoa(n.Port)));if err!=nil{return nil,err};cfg.ServerAddr=a}
 c,_,err:=hy.NewClient(cfg);return c,err
}
func Route(id string)string{return fmt.Sprintf("%s.qimen.invalid:1",id)}
