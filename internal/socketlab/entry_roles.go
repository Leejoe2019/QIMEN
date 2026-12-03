package socketlab

import (
 "context"
 "crypto/tls"
 "errors"
 "net"
 "time"

 quic "github.com/quic-go/quic-go"
)

// NewDetachedServer is an isolated entry-mode relay: it creates exactly one
// server process's TCP and UDP listeners on the same loopback numeric port.
// It does NOT start the old in-process SOCKS test fixture.
func NewDetachedServer(parent context.Context,cert *tls.Config,token [16]byte,tcpAddr,udpAddr string,ttl time.Duration,udpDisabled bool)(*StreamLab,error){
 if cert==nil||len(cert.Certificates)==0||cert.InsecureSkipVerify||token==([16]byte{}){return nil,ErrStreamAuth}
 tcpIP,tcpPort,e:=net.SplitHostPort(tcpAddr);if e!=nil||tcpIP!="127.0.0.1"{return nil,ErrStreamAuth}
 udpIP,udpPort,e:=net.SplitHostPort(udpAddr);if e!=nil||udpIP!="127.0.0.1"||tcpPort!=udpPort{return nil,ErrStreamAuth}
 if ttl<=0{ttl=2*time.Second}
 ctx,cancel:=context.WithCancel(parent)
 tc:=cert.Clone();tc.MinVersion=tls.VersionTLS13
 tcp,e:=tls.Listen("tcp",tcpAddr,tc)
 if e!=nil{cancel();return nil,e}
 qc:=tc.Clone();qc.NextProtos=[]string{streamALPN}
 var udp *quic.Listener
 if !udpDisabled {
  udp,e=quic.ListenAddr(udpAddr,qc,&quic.Config{MaxIdleTimeout:time.Second})
  if e!=nil{_ =tcp.Close();cancel();return nil,e}
 }
 lab:=&StreamLab{ctx:ctx,cancel:cancel,token:token,tls:tc,tcp:tcp,udp:udp,ttl:ttl,
  sessions:map[[16]byte]*streamSession{},allowTCPStart:true}
 go lab.acceptTCP()
 if udp!=nil{go lab.acceptQUIC()}
 go func(){<-ctx.Done();lab.Close()}()
 return lab,nil
}

// NewDetachedClient has NO server-side listener and NO local SOCKS listener.
// The real qimen.Client owns the actual SOCKS socket and passes its accepted
// socket to HandleSOCKSConnection, so the original connection remains intact.
func NewDetachedClient(parent context.Context,tlsConf *tls.Config,token [16]byte,remoteAddr string)(*StreamLab,error){
 if tlsConf==nil||tlsConf.RootCAs==nil||tlsConf.InsecureSkipVerify||token==([16]byte{}){return nil,ErrStreamAuth}
 ip,_,e:=net.SplitHostPort(remoteAddr);if e!=nil||ip!="127.0.0.1"{return nil,ErrStreamAuth}
 ctx,cancel:=context.WithCancel(parent)
 lab:=&StreamLab{ctx:ctx,cancel:cancel,token:token,tls:tlsConf.Clone(),remoteAddr:remoteAddr,
  sessions:map[[16]byte]*streamSession{},ttl:2*time.Second}
 go func(){<-ctx.Done();lab.Close()}()
 return lab,nil
}

func (l *StreamLab) HandleSOCKSConnection(c net.Conn) {
 if l.remoteAddr==""{_ =c.Close();return}
 l.handleSOCKS(c)
}
func (l *StreamLab) ServerAddresses()(string,string,error){
 if l.tcp==nil{return "","",errors.New("not a detached server")}
 if l.udp==nil{return l.tcp.Addr().String(),"disabled",nil}
 return l.tcp.Addr().String(),l.udp.Addr().String(),nil
}
func (l *StreamLab) ServeUntilDone()error{
 if l.tcp==nil{return errors.New("not a detached server")}
 <-l.ctx.Done()
 l.Close()
 return nil
}
