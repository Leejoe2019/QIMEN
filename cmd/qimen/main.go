package main

import (
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "log"
 "net"
 "os"
 "os/exec"
 "os/signal"
 "strconv"
 "strings"
 "syscall"
 "github.com/Leejoe2019/QIMEN/core"
)

func hop(cfg core.ServerConfig)(func(),error){
 if cfg.Hop=="" { return func(){},nil }
 host,p,e:=net.SplitHostPort(cfg.Listen);if e!=nil{return nil,e}
 if host!="0.0.0.0"&&net.ParseIP(host).To4()==nil{return nil,errors.New("automatic hopping requires IPv4 listen address")}
 port,e:=strconv.Atoi(p);if e!=nil||port<1||port>65535{return nil,errors.New("bad listen port")}
 parts:=strings.Split(cfg.Hop,"-");if len(parts)!=2{return nil,errors.New("hop must be start-end")}
 lo,e1:=strconv.Atoi(parts[0]);hi,e2:=strconv.Atoi(parts[1]);if e1!=nil||e2!=nil||lo<1||hi>65535||lo>hi{return nil,errors.New("invalid hop range")}
 rule:=[]string{"PREROUTING","-p","udp","-m","addrtype","--dst-type","LOCAL","--dport",fmt.Sprintf("%d:%d",lo,hi)}
 if host!="0.0.0.0"{rule=append(rule,"-d",host)}
 rule=append(rule,"-m","comment","--comment","qimen-hy2-porthop","-j","REDIRECT","--to-ports",p)
 bin:="iptables"
 if _,err:=exec.Command(bin,"-w","-t","nat","-S","PREROUTING").CombinedOutput();err!=nil{
  if legacy,lookErr:=exec.LookPath("iptables-legacy");lookErr==nil{bin=legacy}
 }
 run:=func(op string)error{
  args:=append([]string{"-w","-t","nat",op},rule...)
  b,e:=exec.Command(bin,args...).CombinedOutput()
  if e!=nil{return fmt.Errorf("%s %s: %w: %s",bin,op,e,b)}
  return nil
 }
 check:=append([]string{"-w","-t","nat","-C"},rule...)
 if _,e=exec.Command(bin,check...).CombinedOutput();e!=nil{
  if e=run("-A");e!=nil{return nil,e}
 }
 log.Printf("QIMEN port hopping %s via %s -> %s",cfg.Hop,bin,p)
 return func(){if e:=run("-D");e!=nil{log.Print(e)}},nil
}
func main(){
 path:=flag.String("config","config.json","JSON configuration");flag.Parse()
 b,e:=os.ReadFile(*path);if e!=nil{log.Fatal(e)}
 var c core.ServerConfig;if e=json.Unmarshal(b,&c);e!=nil{log.Fatal(e)}
 s,e:=core.Serve(c);if e!=nil{log.Fatal(e)};defer s.Close()
 cleanup,e:=hop(c);if e!=nil{log.Fatal(e)};defer cleanup()
 sig:=make(chan os.Signal,1);signal.Notify(sig,syscall.SIGINT,syscall.SIGTERM)
 go func(){<-sig;s.Close()}()
 log.Printf("QIMEN rewrite preview listening on %s",c.Listen)
 if e=s.Serve();e!=nil{log.Print(e)}
}
