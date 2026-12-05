package core
import("encoding/json";"errors";"net";"strings";"testing";"time")
func TestFailureRedaction(t *testing.T){
 for _,p:=range []struct{in,want string}{{"x509: secret","tls"},{"authentication: secret","auth"},{"timeout: secret","timeout"},{"secret url","unreachable"}}{if got:=FailureCode(errors.New(p.in));got!=p.want||strings.Contains(got,"secret"){t.Fatal(got)}}
}
func TestProbeBlackhole(t *testing.T){
 p,e:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{t.Fatal(e)};defer p.Close()
 n:=Node{ID:"local-test",Host:"127.0.0.1",Port:p.LocalAddr().(*net.UDPAddr).Port,Auth:"test-only-auth-123456"};b,_:=json.Marshal(n)
 start:=time.Now();got:=ProbeResult(string(b),700*time.Millisecond)
 if got!="timeout"{t.Fatalf("want timeout, got %s",got)}
 if time.Since(start)>3*time.Second{t.Fatal("probe exceeded deadline")}
}
