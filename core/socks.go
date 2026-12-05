package core
import("encoding/binary";"errors";"io";"net";"strconv";"time")
func readAddr(r io.Reader,typ byte)(string,error){
 var n int;switch typ{case 1:n=4;case 4:n=16;case 3:var l [1]byte;if _,e:=io.ReadFull(r,l[:]);e!=nil{return "",e};n=int(l[0]);default:return "",errors.New("bad address")}
 b:=make([]byte,n+2);if _,e:=io.ReadFull(r,b);e!=nil{return "",e}
 host:=string(b[:n]);if typ!=3{host=net.IP(b[:n]).String()};return net.JoinHostPort(host,strconv.Itoa(int(binary.BigEndian.Uint16(b[n:])))),nil
}
func ServeSOCKS(l net.Listener,cfg ClientConfig)error{
 for{c,e:=l.Accept();if e!=nil{return e};go socks(c,cfg)}
}
func socks(c net.Conn,cfg ClientConfig){
 defer c.Close();c.SetDeadline(time.Now().Add(25*time.Second))
 var h [2]byte;if _,e:=io.ReadFull(c,h[:]);e!=nil||h[0]!=5{return};methods:=make([]byte,h[1]);if _,e:=io.ReadFull(c,methods);e!=nil{return};ok:=false;for _,m:=range methods{if m==0{ok=true}};if !ok{WriteAll(c,[]byte{5,255});return};if WriteAll(c,[]byte{5,0})!=nil{return}
 var req [4]byte;if _,e:=io.ReadFull(c,req[:]);e!=nil||req[0]!=5{return}
 target,e:=readAddr(c,req[3]);if e!=nil{return}
 reply:=[]byte{5,0,0,1,0,0,0,0,0,0}
 if req[1]==3{c.SetDeadline(time.Time{});dnsRelay(c,cfg);return}
 if req[1]!=1{reply[1]=7;WriteAll(c,reply);return}
 p,e:=Open(cfg,target);if e!=nil{reply[1]=1;WriteAll(c,reply);return};defer p.Close()
 if WriteAll(c,reply)!=nil{return};c.SetDeadline(time.Time{})
 go func(){io.Copy(p,c);p.Close()}()
 io.Copy(c,p)
}
// Only DNS UDP is supported in this MVP; tunnel DNS using TCP to the same resolver.
// Other UDP is dropped, not sent directly.
func dnsRelay(c net.Conn,cfg ClientConfig){
 u,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{return};defer u.Close()
 port:=u.LocalAddr().(*net.UDPAddr).Port
 if WriteAll(c,[]byte{5,0,0,1,127,0,0,1,byte(port>>8),byte(port)})!=nil{return}
 go func(){io.Copy(io.Discard,c);u.Close()}()
 buf:=make([]byte,65535);limit:=make(chan struct{},16)
 for{n,src,e:=u.ReadFromUDP(buf);if e!=nil{return};if !src.IP.IsLoopback()||n<10||buf[0]!=0||buf[1]!=0||buf[2]!=0||buf[3]!=1{continue};if binary.BigEndian.Uint16(buf[8:10])!=53{continue}
 b:=append([]byte(nil),buf[:n]...);select{case limit<-struct{}{}:default:continue}
 go func(){defer func(){<-limit}();dest:=net.JoinHostPort(net.IP(b[4:8]).String(),"53");p,e:=Open(cfg,dest);if e!=nil{return};defer p.Close();p.SetDeadline(time.Now().Add(15*time.Second));q:=b[10:];var h [2]byte;binary.BigEndian.PutUint16(h[:],uint16(len(q)));if WriteAll(p,h[:])!=nil||WriteAll(p,q)!=nil{return};if _,e=io.ReadFull(p,h[:]);e!=nil{return};r:=make([]byte,int(binary.BigEndian.Uint16(h[:])));if _,e=io.ReadFull(p,r);e!=nil{return};u.WriteToUDP(append(b[:10],r...),src)}()
 }
}
