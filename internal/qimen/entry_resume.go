package qimen

import (
 "context"
 "crypto/sha256"
 "errors"
 "fmt"
 "log"
 "net"
 "strings"
 "time"

 "github.com/Leejoe2019/QIMEN/internal/socketlab"
)

func entryResumeToken(token string)([16]byte,error){
 var out [16]byte
 if len(token)<12||len(token)>128{return out,errors.New("entry resume token must be 12..128 bytes")}
 digest:=sha256.Sum256([]byte(token));copy(out[:],digest[:16])
 return out,nil
}

// A distinct opt-in application protocol is used only on loopback and never
// mixed with production QIMEN transport selectors.
func(s *Server) serveEntryResume(ctx context.Context)error{
 if s.UDPListen==""||s.UDPListen=="-"{return errors.New("entry_resume requires udp_listen")}
 tcpIP,tcpPort,e:=net.SplitHostPort(s.Listen)
 if e!=nil||tcpIP!="127.0.0.1"{return errors.New("entry_resume requires 127.0.0.1 TCP listener")}
 udpIP,udpPort,e:=net.SplitHostPort(s.UDPListen)
 if e!=nil||udpIP!="127.0.0.1"||udpPort!=tcpPort{return errors.New("entry_resume requires matched loopback TCP/UDP port")}
 key,e:=entryResumeToken(s.Token);if e!=nil{return e}
 lab,e:=socketlab.NewDetachedServer(ctx,s.TLSConfig,key,s.Listen,s.UDPListen,2*time.Second,s.EntryUDPBlackhole)
 if e!=nil{return fmt.Errorf("entry_resume server startup: %w",e)}
 if s.EntryFaultDirection!=""{
  lab.SetFaults(socketlab.StreamFault{Direction:s.EntryFaultDirection,At:s.EntryFaultAfter,OnPath:"quic"})
  lab.SetFailTCPOnFault(s.EntryFailBackup)
 }
 defer lab.Close()
 s.logger().Printf("ENTRY_MODE server started TLS/TCP=%s QUIC/UDP=%s",s.Listen,s.UDPListen)
 return lab.ServeUntilDone()
}

func(c *Client) startEntryResume(ctx context.Context)error{
 if len(c.Servers)!=1{return errors.New("entry_resume requires one server")}
 if !strings.HasPrefix(c.Listen,"127.0.0.1:"){return errors.New("entry_resume SOCKS5 must bind loopback")}
 host,_,e:=net.SplitHostPort(c.Servers[0]);if e!=nil||host!="127.0.0.1"{return errors.New("entry_resume relay must be loopback")}
 key,e:=entryResumeToken(c.Token);if e!=nil{return e}
 lab,e:=socketlab.NewDetachedClient(ctx,c.TLSConfig,key,c.Servers[0]);if e!=nil{return e}
 lab.SetEventSink(func(v socketlab.StreamEvent){c.logger().Printf("ENTRY_PATH_JSON path=%s dir=%s ack=%d sent=%d retry=%d event=%s",v.Path,v.Direction,v.Ack,v.Sent,v.Retry,v.Name)})
 c.entryResumeLab=lab
 c.logger().Printf("ENTRY_MODE client started remote=%s",c.Servers[0])
 return nil
}
func(c *Client) handleSOCKSResume(conn net.Conn){
 if c.entryResumeLab==nil{_ =conn.Close();log.Print("ENTRY_MODE no authenticated client session");return}
 c.entryResumeLab.HandleSOCKSConnection(conn)
}
