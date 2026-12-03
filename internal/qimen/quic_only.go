package qimen

import (
 "context"
 "crypto/tls"
 "errors"
 "fmt"
 "net"
 "sync"
 "time"

 quic "github.com/quic-go/quic-go"
)

const quicOnlyALPN = "qimen-quic-udp-only-v1"

// serveQUICOnly is opt-in. It owns a UDP listener and never binds TCP.
func (s *Server) serveQUICOnly(ctx context.Context) error {
 if s.UDPListen == "" || s.UDPListen == "-" {
  return errors.New("QUIC-only mode requires udp_listen")
 }
 config := s.TLSConfig.Clone()
 config.MinVersion = tls.VersionTLS13
 config.NextProtos = []string{quicOnlyALPN}
 listener, err := quic.ListenAddr(s.UDPListen, config, asymQUICSettings())
 if err != nil { return fmt.Errorf("QUIC-only UDP listen: %w", err) }
 return s.serveQUICListener(ctx,listener)
}

func (s *Server) serveQUICListener(ctx context.Context,listener *quic.Listener)error{
 defer listener.Close()
 go func() { <-ctx.Done(); _ = listener.Close() }()
 s.logger().Printf("QIMEN experimental QUIC relay on UDP %s", listener.Addr())
 for {
  conn, err := listener.Accept(ctx)
  if err != nil {
   if ctx.Err() != nil { return nil }
   return err
  }
  go s.serveQUICOnlyConn(ctx, conn)
 }
}

func (s *Server) serveQUICOnlyConn(ctx context.Context, q quic.Connection) {
 defer q.CloseWithError(0, "")
 timeout := s.DialTimeout
 if timeout <= 0 { timeout = 10*time.Second }
 handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
 defer cancel()
 stream, err := q.AcceptStream(handshakeCtx)
 if err != nil { return }
 _ = stream.SetDeadline(time.Now().Add(timeout))
 msg, err := ReadMessage(stream)
 if err != nil { return }
 if !s.authorized(msg.Token) {
  _ = WriteMessage(stream, Message{Error:"authentication failed"})
  return
 }
 if msg.Type != "connect" {
  _ = WriteMessage(stream, Message{Error:"unsupported request"})
  return
 }
 if _, _, err := net.SplitHostPort(msg.Target); err != nil {
  _ = WriteMessage(stream, Message{Error:"invalid destination"})
  return
 }
 remote, err := net.DialTimeout("tcp", msg.Target, timeout)
 if err != nil {
  _ = WriteMessage(stream, Message{Error:"connect failed"})
  return
 }
 defer remote.Close()
 if err := WriteMessage(stream, Message{OK:true}); err != nil { return }
 _ = stream.SetDeadline(time.Time{})
 bridge(&quicOnlyStream{Stream:stream, connection:q}, remote)
}

func (c *Client) dialQUICOnly(ctx context.Context, server, target string) (net.Conn,error) {
 if c.TLSConfig == nil { return nil, errors.New("QUIC requires TLS configuration") }
 tc := c.TLSConfig.Clone()
 if tc.InsecureSkipVerify { return nil, errors.New("QUIC-only requires TLS certificate verification") }
 tc.MinVersion = tls.VersionTLS13
 tc.NextProtos = []string{quicOnlyALPN}
 q, err := quic.DialAddr(ctx, server, tc, asymQUICSettings())
 if err != nil { return nil, err }
 success := false
 defer func(){if !success { _ = q.CloseWithError(1,"dial failed") }}()
 stream, err := q.OpenStreamSync(ctx)
 if err != nil { return nil, err }
 timeout := c.DialTimeout
 if timeout <= 0 { timeout = 10*time.Second }
 _ = stream.SetDeadline(time.Now().Add(timeout))
 if err := WriteMessage(stream, Message{Type:"connect",Target:target,Token:c.Token}); err != nil { return nil,err }
 reply, err := ReadMessage(stream)
 if err != nil { return nil,err }
 if !reply.OK { return nil, fmt.Errorf("QUIC relay rejected: %s",reply.Error) }
 _ = stream.SetDeadline(time.Time{})
 success = true
 return &quicOnlyStream{Stream:stream, connection:q},nil
}

// Implement net.Conn so the existing SOCKS5 full-duplex bridge remains unchanged.
type quicOnlyStream struct {
 quic.Stream
 connection quic.Connection
 once sync.Once
}
func (c *quicOnlyStream) LocalAddr() net.Addr { return c.connection.LocalAddr() }
func (c *quicOnlyStream) RemoteAddr() net.Addr { return c.connection.RemoteAddr() }
func (c *quicOnlyStream) CloseWrite() error { return c.Stream.Close() }
func (c *quicOnlyStream) Close() error {
 c.once.Do(func(){
  _ = c.Stream.Close()
  c.Stream.CancelRead(0)
  _ = c.connection.CloseWithError(0,"")
 })
 return nil
}
var _ net.Conn = (*quicOnlyStream)(nil)
