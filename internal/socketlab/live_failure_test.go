package socketlab

import (
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/json"
 "errors"
 "sync/atomic"
 "testing"
 "time"
)

// Live-abort test: 32 actual 1KiB frames enter a verified QUIC/TLS stream.
// The QUIC connection is terminated with a nonzero transport error while the
// stream is still open. Only THEN may the second TLS/TCP path be used. This
// differs from the staged stop/start regression in TestRealSocketsAB.
func TestRealQUICMidStreamAbortAndRecovery(t *testing.T){
 for _,policy:=range []string{"quic-only","limited-retry","degradation-redundancy"}{
  t.Run(policy,func(t *testing.T){
   ctx,cancel:=context.WithTimeout(context.Background(),6*time.Second)
   defer cancel()
   session:=newSession(93)
   payload:=payloadFor(93)
   expectedHash:=sha256.Sum256(payload)
   frames,e:=split(session,payload);if e!=nil{t.Fatal(e)}
   receiver:=&Receiver{ID:session}
   var rejected atomic.Int64
   cfg:=Config{TLS:testSecureConfig(t),Token:newSession(52)}
   links,e:=NewLoopbackLinks(ctx,cfg,func(f Frame){if err:=receiver.Add(f);err!=nil{rejected.Add(1)}})
   if e!=nil{t.Fatal(e)}
   defer links[0].Stop()
   budget,e:=NewBudget(session,len(payload));if e!=nil{t.Fatal(e)}
   beginning:=time.Now()
   live,e:=links[0].Dial(ctx);if e!=nil{t.Fatal(e)}
   quicConn,ok:=live.(*ownedQUIC);if !ok{t.Fatal("not a real QUIC transport")}
   // No FIN, no ACK, and no completed stream: a real mid-stream abort.
   for _,f:=range frames[:32]{
    if e:=budget.Reserve(f);e!=nil{t.Fatal(e)}
    if _,e:=SendFrame(quicConn,f);e!=nil{t.Fatal(e)}
   }
   if !waitFor(receiver,32*FrameBytes,500*time.Millisecond){
    t.Fatal("first half was not received before QUIC abort")
   }
   failureAt:=time.Now()
   if e:=quicConn.connection.CloseWithError(42,"injected live path loss");e!=nil{t.Fatal(e)}
   recovery:=int64(0)
   // Explicit connection failure is the degradation signal. There are no
   // speculative duplicates on a healthy connection.
   if policy!="quic-only"{
    n,err:=sendChunk(ctx,links[1],cfg.Token,frames[32:],budget)
    _=n
    if err!=nil{t.Fatal(err)}
    if policy=="degradation-redundancy"{
     // Four bounded duplicates after evidence of failure, not an assertion
     // of proactive prediction. Receiver accepts each logical chunk once.
     if _,err=sendChunk(ctx,links[1],cfg.Token,frames[28:32],budget);err!=nil{t.Fatal(err)}
    }
    if !waitFor(receiver,len(payload),time.Second){t.Fatal("post-failure TCP recovery incomplete")}
    recovery=time.Since(failureAt).Milliseconds()
   }
   result,got:=receiver.Result()
   shouldComplete:=policy!="quic-only"
   if result.Completed!=shouldComplete{t.Fatalf("completion %v want %v",result.Completed,shouldComplete)}
   if shouldComplete {
    h:=sha256.Sum256(got)
    if h!=expectedHash{t.Fatalf("hash mismatch want=%x got=%x",expectedHash,h)}
   }
   sent,extra:=budget.Snapshot()
   if sent>budget.MaxWireBytes||extra>MaxExtraBytes||result.PeakBuffer>MaxBufferedFrames||rejected.Load()!=0 {
    t.Fatalf("bounds exceeded sent=%d extra=%d peak=%d rejects=%d",sent,extra,result.PeakBuffer,rejected.Load())
   }
   record:=abOutput{Case:"live-quic-connection-abort",Policy:policy,Success:result.Completed,
    CompleteBytes:result.Bytes,SentBytes:sent,ExtraBytes:extra,RecoveryMS:recovery,
    DurationMS:time.Since(beginning).Milliseconds(),Duplicates:result.DuplicateFrames,
    OutOfOrder:result.OutOfOrder,PeakBuffered:result.PeakBuffer,SHA256:result.Hash}
   raw,e:=json.Marshal(record);if e!=nil{t.Fatal(e)}
   t.Logf("SOCKET_LIVE_JSON %s",raw)
  })
 }
}

func TestSocketSessionIsolationAcrossBothPaths(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 legitimate:=newSession(4)
 foreign:=newSession(5)
 payload:=bytes.Repeat([]byte("session-bound"),600)
 receiver:=&Receiver{ID:legitimate}
 var rejected atomic.Int64
 cfg:=Config{TLS:testSecureConfig(t),Token:newSession(52)}
 links,e:=NewLoopbackLinks(ctx,cfg,func(f Frame){
  if err:=receiver.Add(f);err!=nil{
   if err.Error()!="session mismatch"{rejected.Add(100)}else{rejected.Add(1)}
  }
 })
 if e!=nil{t.Fatal(e)}
 defer links[0].Stop()
 other,e:=split(foreign,[]byte("must never enter legitimate output"));if e!=nil{t.Fatal(e)}
 first,e:=links[1].Dial(ctx);if e!=nil{t.Fatal(e)}
 if _,e:=SendFrame(first,other[0]);e!=nil{t.Fatal(e)}
 if e:=FinishSession(first);e!=nil{t.Fatal(e)}
 first.Close()
 intended,e:=split(legitimate,payload);if e!=nil{t.Fatal(e)}
 second,e:=links[0].Dial(ctx);if e!=nil{t.Fatal(e)}
 for _,f:=range intended{if _,e:=SendFrame(second,f);e!=nil{t.Fatal(e)}}
 if e:=FinishSession(second);e!=nil{t.Fatal(e)}
 second.Close()
 if !waitFor(receiver,len(payload),time.Second){t.Fatal("real socket session did not complete")}
 result,got:=receiver.Result()
 if !result.Completed||!bytes.Equal(got,payload)||rejected.Load()!=1{
  t.Fatalf("cross-session contamination: success=%v rejects=%d",result.Completed,rejected.Load())
 }
 t.Logf("SOCKET_ISOLATION_JSON {\"rejected_foreign_frames\":%d,\"completed_bytes\":%d,\"hash\":%q}",rejected.Load(),len(got),result.Hash)
}

func TestSenderBudgetHardLimit(t *testing.T){
 id:=newSession(10)
 frames,e:=split(id,make([]byte,FrameBytes));if e!=nil{t.Fatal(e)}
 b,e:=NewBudget(id,FrameBytes);if e!=nil{t.Fatal(e)}
 if e:=b.Reserve(frames[0]);e!=nil{t.Fatal(e)}
 if e:=b.Reserve(frames[0]);e!=nil{t.Fatal(e)}
 if e:=b.Reserve(frames[0]);!errors.Is(e,ErrBudgetExceeded){t.Fatalf("excess duplicates not rejected: %v",e)}
 wrong:=frames[0];wrong.Session=newSession(11)
 if e:=b.Reserve(wrong);e==nil{t.Fatal("foreign session exceeded budget boundary")}
 if b.SentBytes>2*(FrameBytes+28){t.Fatal("unbounded send budget")}
}
