package qimen

import (
 "net"
 "testing"
)

func TestAsymQUICVirtualListenerRegistrationIdentity(t *testing.T) {
 local := &net.UDPAddr{IP: net.IPv4(127,0,0,1), Port:43}
 a := &asymQUICPacketConn{local:local,id:[12]byte{1}}
 b := &asymQUICPacketConn{local:local,id:[12]byte{2}}
 key := func(p *asymQUICPacketConn) string {
  addr := p.LocalAddr()
  return addr.Network()+" "+addr.String()
 }
 first := key(a)
 if first == key(b) { t.Fatal("virtual listeners share registration key") }
 if first != key(a) { t.Fatal("registration key changed during session") }
 if local.Port != 43 { t.Fatal("physical listener port changed") }
}
