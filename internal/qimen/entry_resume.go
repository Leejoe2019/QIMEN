package qimen

import (
 "context"
 "crypto/sha256"
 "crypto/tls"
 "errors"
 "fmt"
 "net"
 "strings"
 "sync"
 "time"

 "github.com/Leejoe2019/QIMEN/internal/socketlab"
)

// EntryResume intentionally uses a distinct isolated listener and wire
// format, not the production QIMEN bridge, and never changes default modes.
// A future release must remove loopback confinement only after security review.
var entryResumeMu sync.Mutex
var entryResumeLab *socketlab.StreamLab

func newEntryResumeLab(ctx context.Context,cert *tls.Config,token string)(*socketlab.StreamLab,error){
 if !strings.HasPrefix(token,"")||token==""{return nil,errors.New("entry resume token missing")}
 if len(token)>64{return nil,errors.New("entry resume token maximum 64 bytes")}
 var key [16]byte
 digest:=sha256.Sum256([]byte(token));copy(key[:],digest[:16])
 return socketlab.NewStreamLab(ctx,cert,key,2*time.Second)
}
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
