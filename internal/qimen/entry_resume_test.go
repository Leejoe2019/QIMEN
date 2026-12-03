package qimen

import (
 "context"
 "crypto/tls"
 "strings"
 "testing"
)

func TestEntryResumeFailClosedWithoutSplitRoles(t *testing.T){
 server:=&Server{Listen:"127.0.0.1:43",UDPListen:"127.0.0.1:43",EntryResume:true,Token:"test-only",TLSConfig:&tls.Config{}}
 err:=server.serveEntryResume(context.Background())
 if err==nil||!strings.Contains(err.Error(),"listener injection unavailable"){t.Fatalf("do not expose fixture as real relay: %v",err)}
 for _,addr:=range []string{"0.0.0.0:43","[::]:43","192.0.2.1:43"}{
  server.Listen=addr
  if e:=server.serveEntryResume(context.Background());e==nil{t.Fatalf("nonloopback service accepted: %s",addr)}
 }
}
