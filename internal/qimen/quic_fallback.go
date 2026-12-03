package qimen

import (
 "context"
 "crypto/tls"
 "crypto/x509"
 "strings"
 "errors"
 "fmt"
 "net"
 "time"
)

// Connect-time QUIC-first fallback. It never retransmits or replays application
// data: an established stream is returned unchanged to the SOCKS5 bridge.
// A failed initial QUIC attempt places that server on a bounded hold-down.
func (c *Client) dialQUICWithFallback(ctx context.Context,server,target string)(net.Conn,error){
 hold:=c.QUICFallbackHoldDown
 if hold<=0{hold=2*time.Second}
 c.fallbackMu.Lock()
 until:=c.fallbackUntil[server]
 c.fallbackMu.Unlock()
 if !time.Now().Before(until){
  // Reserve part of the caller's deadline for a fresh authenticated TCP
  // connect. Never extend the caller's overall timeout or replay payload.
  quicBudget:=c.DialTimeout/3
  if quicBudget<=0{quicBudget=400*time.Millisecond}
  if quicBudget<100*time.Millisecond{quicBudget=100*time.Millisecond}
  if deadline,ok:=ctx.Deadline();ok{
   remaining:=time.Until(deadline)
   if remaining<=0{return nil,ctx.Err()}
   if reserve:=remaining/2;quicBudget>reserve{quicBudget=reserve}
  }
  quicCtx,quicCancel:=context.WithTimeout(ctx,quicBudget)
  conn,err:=c.dialQUICOnly(quicCtx,server,target)
  quicCancel()
  if err==nil{
   c.fallbackMu.Lock();delete(c.fallbackUntil,server);c.fallbackMu.Unlock()
   return conn,nil
  }
  // Certificate and authorization failures are not signals for a transport
  // downgrade. In those cases a second route must not be attempted.
  if isQUICSecurityFailure(err){return nil,err}
  c.fallbackMu.Lock()
  if c.fallbackUntil==nil{c.fallbackUntil=make(map[string]time.Time)}
  c.fallbackUntil[server]=time.Now().Add(hold)
  c.fallbackMu.Unlock()
  c.logger().Printf("QUIC connect failed; TCP fallback eligible: %T",err)
 }
 if ctx.Err()!=nil{return nil,ctx.Err()}
 // The TLS/TCP path performs its own certificate validation and token auth.
 tunnel,err:=c.dialTunnel(ctx,server,"connect",target)
 if err!=nil{return nil,fmt.Errorf("QUIC/TCP connect fallback failed: %w",err)}
 return tunnel.conn,nil
}

func isQUICSecurityFailure(err error)bool{
 if err==nil{return false}
 // Go TLS errors wrap x509 errors; callers must not mask verification failure.
 var certErr *tls.CertificateVerificationError
 var unknown x509.UnknownAuthorityError
 var invalid x509.CertificateInvalidError
 var hostname x509.HostnameError
 var postTLS *quicPostHandshakeError
 if errors.As(err,&postTLS){return true}
 if errors.As(err,&certErr)||errors.As(err,&unknown)||errors.As(err,&invalid)||errors.As(err,&hostname){return true}
 return strings.Contains(err.Error(),"QUIC relay rejected:") || strings.Contains(err.Error(),"requires TLS certificate verification")
}
