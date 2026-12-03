package socketlab

import (
 "errors"
 "sync"
)

var ErrBudgetExceeded=errors.New("socketlab session transmission budget exceeded")

// Budget limits application-level framed send attempts per logical session.
// It does not account for QUIC/TLS/IP framing or packets retransmitted by
// transport stacks. It is not a network-bandwidth budget.
type Budget struct {
 mu sync.Mutex
 Session [16]byte
 Total uint32
 MaxWireBytes int
 SentBytes int
 ExtraBytes int
 seen map[uint32]bool
}
func NewBudget(session [16]byte,payloadLen int)(*Budget,error){
 if payloadLen<=0||payloadLen>MaxPayloadBytes{return nil,errTooLarge}
 frames:=(payloadLen+FrameBytes-1)/FrameBytes
 return &Budget{Session:session,Total:uint32(frames),MaxWireBytes:2*(payloadLen+frames*28),seen:make(map[uint32]bool)},nil
}
func (b *Budget) Reserve(f Frame)error{
 b.mu.Lock();defer b.mu.Unlock()
 if f.Session!=b.Session||f.Total!=b.Total||f.Seq>=b.Total||len(f.Data)>FrameBytes{
  return errors.New("frame does not match budget session")
 }
 wire:=28+len(f.Data)
 extra:=0
 if b.seen[f.Seq]{extra=wire}
 if b.SentBytes+wire>b.MaxWireBytes||b.ExtraBytes+extra>MaxExtraBytes{
  return ErrBudgetExceeded
 }
 b.SentBytes+=wire
 b.ExtraBytes+=extra
 b.seen[f.Seq]=true
 return nil
}
func (b *Budget) Snapshot()(sent,extra int){
 b.mu.Lock();defer b.mu.Unlock()
 return b.SentBytes,b.ExtraBytes
}
