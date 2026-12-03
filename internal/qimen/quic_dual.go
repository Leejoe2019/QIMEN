package qimen

import (
 "context"
 "crypto/tls"
 "errors"
 "fmt"
 "net"

 quic "github.com/quic-go/quic-go"
)

// serveQUICDual is an isolated opt-in A/B relay. TCP and native QUIC
// listen on the same numeric port but different transports. Neither the
// existing UDP probe mux nor HTTP/3 benchmark binds this UDP socket.
func (s *Server) serveQUICDual(ctx context.Context)error{
 if s.UDPListen==""||s.UDPListen=="-"{return errors.New("QUIC dual mode requires udp_listen")}
 tcpConfig:=s.TLSConfig.Clone()
 tcpConfig.NextProtos=append(tcpConfig.NextProtos,"h2")
 tcp,err:=tls.Listen("tcp",s.Listen,tcpConfig)
 if err!=nil{return err}
 defer tcp.Close()
 quicConfig:=s.TLSConfig.Clone()
 quicConfig.MinVersion=tls.VersionTLS13
 quicConfig.NextProtos=[]string{quicOnlyALPN}
 udp,err:=quic.ListenAddr(s.UDPListen,quicConfig,asymQUICSettings())
 if err!=nil{return fmt.Errorf("QUIC dual UDP bind: %w",err)}
 go func(){_ = s.serveQUICListener(ctx,udp)}()
 go func(){<-ctx.Done();_ = tcp.Close()}()
 s.logger().Printf("experimental dual TCP %s and QUIC UDP %s",tcp.Addr(),udp.Addr())
 for {
  conn,e:=tcp.Accept()
  if e!=nil{
   if ctx.Err()!=nil{return nil}
   _=udp.Close()
   return e
  }
  go s.ServeConn(conn)
 }
}
