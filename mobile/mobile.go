//go:build android

package mobile
import("fmt";"net";"sync";"github.com/Leejoe2019/QIMEN/core";"github.com/xjasonlyu/tun2socks/v2/engine")
var mu sync.Mutex
var listener net.Listener
// Start owns fd; Android excludes this package from the VPN to prevent routing loops.
func Start(config string,fd int)error{
 mu.Lock();defer mu.Unlock()
 if listener!=nil{return fmt.Errorf("already started")}
 cfg,e:=core.ParseClient(config);if e!=nil{return e}
 l,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{return e}
 listener=l;go core.ServeSOCKS(l,cfg)
 engine.Insert(&engine.Key{Device:fmt.Sprintf("fd://%d",fd),Proxy:"socks5://"+l.Addr().String(),MTU:1400,LogLevel:"warn"})
 engine.Start();return nil
}
func Stop(){mu.Lock();defer mu.Unlock();if listener!=nil{engine.Stop();listener.Close();listener=nil}}
