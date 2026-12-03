package qimen

import (
 "context"
 "crypto/tls"
 "testing"
)

// Never allow the opt-in experimental entry to bind public addresses or to
// advertise mismatched TCP/UDP ports.
func TestEntryResumeRejectNonLoopbackAndInvalidPairs(t *testing.T){
 tests:=[]struct{tcp,udp string}{
  {"0.0.0.0:19443","127.0.0.1:19443"},
  {"127.0.0.1:19443","0.0.0.0:19443"},
  {"127.0.0.1:19443","127.0.0.1:19444"},
  {"127.0.0.1:19443","-"},
 }
 for _,tt:=range tests{
  server:=&Server{Listen:tt.tcp,UDPListen:tt.udp,EntryResume:true,Token:"test-only-token",TLSConfig:&tls.Config{}}
  if e:=server.serveEntryResume(context.Background());e==nil{
   t.Fatalf("forbidden experimental bind TCP=%s UDP=%s",tt.tcp,tt.udp)
  }
 }
}
