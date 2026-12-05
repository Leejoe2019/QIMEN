//go:build android

package mobile

import (
 "errors"
 "fmt"
 "net"
 "net/url"
 "sync"
 "time"
 "github.com/Leejoe2019/QIMEN/core"
 tun "github.com/xjasonlyu/tun2socks/v2/core"
 "github.com/xjasonlyu/tun2socks/v2/core/device"
 "github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
 "github.com/xjasonlyu/tun2socks/v2/proxy"
 "github.com/xjasonlyu/tun2socks/v2/tunnel"
 "golang.org/x/sys/unix"
 "gvisor.dev/gvisor/pkg/tcpip/stack"
)

type EventSink interface { Report(node,phase,reason string) }
var mu sync.Mutex
var listener net.Listener
var dev device.Device
var netstack *stack.Stack

// Start takes ownership of the detached fd even on failure. Avoid engine.Start:
// it uses log.Fatalf on errors, terminating the Android process.
func Start(config string,fd int,sink EventSink)(err error){
 mu.Lock();defer mu.Unlock()
 var l net.Listener
 var d device.Device
 var st *stack.Stack
 owned:=true
 defer func(){
  if recover()!=nil{err=errors.New("core initialization panic")}
  if err!=nil{
   if d!=nil{d.Close()}else if owned{_ = unix.Close(fd)}
   if st!=nil{st.Close();st.Wait()}
   if l!=nil{_ = l.Close()}
  }
 }()
 if listener!=nil{return errors.New("already started")}
 cfg,e:=core.ParseClient(config);if e!=nil{return errors.New("invalid configuration")}
 if sink!=nil{cfg.Report=sink.Report}
 l,e=net.Listen("tcp4","127.0.0.1:0");if e!=nil{return errors.New("local listener failure")}
 u,e:=url.Parse("socks5://"+l.Addr().String());if e!=nil{return errors.New("local proxy configuration")}
 p,e:=proxy.Parse(u);if e!=nil{return errors.New("local proxy failure")}
 d,e=fdbased.Open(fmt.Sprint(fd),1400,0);if e!=nil{return errors.New("TUN descriptor failure")}
 owned=false
 tunnel.T().SetProxy(p)
 st,e=tun.CreateStack(&tun.Config{LinkEndpoint:d,TransportHandler:tunnel.T()});if e!=nil{return errors.New("TUN stack failure")}
 listener,dev,netstack=l,d,st
 go func(){if e:=core.ServeSOCKS(l,cfg);e!=nil&& !errors.Is(e,net.ErrClosed)&&sink!=nil{sink.Report("local","core","listener")}}()
 return nil
}
func Stop(){
 mu.Lock();defer mu.Unlock()
 if listener!=nil{_ = listener.Close();listener=nil}
 if dev!=nil{dev.Close();dev=nil}
 if netstack!=nil{netstack.Close();netstack.Wait();netstack=nil}
}
func IsRunning()bool{mu.Lock();defer mu.Unlock();return listener!=nil&&dev!=nil&&netstack!=nil}
func Probe(node string)string{return core.ProbeResult(node,10*time.Second)}
