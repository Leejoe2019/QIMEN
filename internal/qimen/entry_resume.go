package qimen

import (
 "context"
 "crypto/sha256"
 "crypto/tls"
 "errors"
 "fmt"
 "net"
 "strings"
 "time"
)

// EntryResume is a default-off, loopback-confined test gate.
func (s *Server) serveEntryResume(ctx context.Context)error{
 if s.UDPListen=="-"||s.UDPListen==""{return errors.New("entry resume requires UDP listener")}
 if !strings.HasPrefix(s.Listen,"127.0.0.1:")||!strings.HasPrefix(s.UDPListen,"127.0.0.1:"){return errors.New("entry resume is restricted to 127.0.0.1")}
 tcpHost,tcpPort,e:=net.SplitHostPort(s.Listen);if e!=nil||tcpHost!="127.0.0.1"{return errors.New("invalid loopback TCP listener")}
 udpHost,udpPort,e:=net.SplitHostPort(s.UDPListen);if e!=nil||udpHost!="127.0.0.1"||udpPort!=tcpPort{return errors.New("entry resume requires matched TCP/UDP ports")}
 // Stop here rather than falsely exposing the old fixture as a production
 // service: its constructor takes ownership of both sockets and of SOCKS,
 // and binds random ephemeral ports. The entry integration needs explicit
 // listener injection and separate remote client/server roles.
 return fmt.Errorf("entry_resume server listener injection unavailable: TCP/UDP %s, require split socketlab roles",tcpPort)
}
func (c *Client) handleSOCKSResume(conn net.Conn){
 defer conn.Close()
 // Fail closed until a separately running server can be dialed; do not
 // silently switch to legacy QIMEN and replay application traffic.
 _=conn.SetDeadline(time.Now().Add(250*time.Millisecond))
}
