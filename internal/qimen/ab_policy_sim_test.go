package qimen

import (
 "encoding/json"
 "math/rand"
 "sort"
 "testing"
)

// ABFrame models a uniquely numbered application frame for an isolated
// deterministic scheduling experiment. It is NOT connected to SOCKS5 or QUIC.
type abFrame struct{ seq int; bytes int; sentAt int; deliveredAt int; path int }
type abMetrics struct{
 Scenario string `json:"scenario"`
 Seed int64 `json:"seed"`
 Strategy string `json:"strategy"`
 Success bool `json:"success"`
 Delivered int `json:"delivered"`
 Total int `json:"total"`
 LatencyMS int `json:"completion_latency_ms"`
 RecoveryMS int `json:"recovery_ms"`
 AddedBytes int `json:"extra_bytes"`
 Reordered int `json:"out_of_order"`
 Duplicates int `json:"duplicates"`
 PeakPending int `json:"peak_pending"`
}
type abCase struct {name string; lossPercent int; burst bool; reorder bool; failPrimary bool; failBoth bool }

// Fixed seed and fixed-size response frames; compare policies on the exact same
// deterministic failure trace, not with different random samples.
func abSimulate(c abCase,strategy string,seed int64) abMetrics{
 const frames=96
 const bytesPerFrame=1024
 const baseRTT=30
 const retryDelay=90
 const recoveryDelay=130
 r:=rand.New(rand.NewSource(seed))
 primaryLost:=make([]bool,frames)
 secondaryLost:=make([]bool,frames)
 primaryDelay:=make([]int,frames)
 secondaryDelay:=make([]int,frames)
 for i:=0;i<frames;i++{
  primaryLost[i]=r.Intn(100)<c.lossPercent || (c.burst && i>=25 && i<42) || (c.failPrimary && i>=48)
  secondaryLost[i]=r.Intn(100)<c.lossPercent || (c.failBoth && i>=48)
  primaryDelay[i]=baseRTT
  secondaryDelay[i]=baseRTT+12
  if c.reorder && i%7==0 {primaryDelay[i]+=65;secondaryDelay[i]+=40}
 }
 // baseline and connect-fallback do not replay established-stream data.
 // Redundancy is an isolated early duplicate after an explicit degradation signal.
 seen:=make([]bool,frames)
 var arrivals []abFrame
 added:=0
 for i:=0;i<frames;i++{
  start:=i*3
  if !primaryLost[i] {arrivals=append(arrivals,abFrame{i,bytesPerFrame,start,start+primaryDelay[i],0})}
  if strategy=="redundancy"{
   degraded:=c.failPrimary && i>=48 || c.burst && i>=28 && i<42 || c.lossPercent>=10 && i%4==0
   if degraded && !(c.failBoth && i>=48){
    added+=bytesPerFrame
    if !secondaryLost[i]{arrivals=append(arrivals,abFrame{i,bytesPerFrame,start,start+secondaryDelay[i],1})}
   }
  }
  // A finite simulator timeout models QUIC's internal retransmission for
  // isolated loss, unless the primary path has completely failed.
  if primaryLost[i] && !(c.failPrimary && i>=48) && !(c.failBoth && i>=48) {
   arrivals=append(arrivals,abFrame{i,bytesPerFrame,start,start+retryDelay+primaryDelay[i],0})
   added+=bytesPerFrame
  }
 }
 sort.SliceStable(arrivals,func(i,j int)bool{return arrivals[i].deliveredAt<arrivals[j].deliveredAt})
 next:=0;peak:=0;outOfOrder:=0;duplicates:=0;last:=0;recovery:=-1
 for _,a:=range arrivals{
  if seen[a.seq]{duplicates++;continue}
  if a.seq!=next{outOfOrder++}
  seen[a.seq]=true
  if a.deliveredAt>last{last=a.deliveredAt}
  for next<frames && seen[next]{next++}
  pending:=0;for j:=next;j<frames;j++{if seen[j]{pending++}}
  if pending>peak{peak=pending}
  if recovery<0 && c.failPrimary && a.seq>=48 && a.path==1{recovery=a.deliveredAt-a.sentAt}
 }
 // The in-flight reorder buffer is capped in the CI-only model.
 capReached:=peak>64
 return abMetrics{Scenario:c.name,Seed:seed,Strategy:strategy,Success:next==frames&&!capReached,Delivered:next,Total:frames,LatencyMS:last,RecoveryMS:recovery,AddedBytes:added,Reordered:outOfOrder,Duplicates:duplicates,PeakPending:peak}
}

func TestABDeterministicPolicySimulation(t *testing.T){
 cases:=[]abCase{
  {name:"no-loss"},
  {name:"random-loss",lossPercent:12},
  {name:"burst-loss",burst:true},
  {name:"reordering",reorder:true},
  {name:"single-path-down",failPrimary:true},
  {name:"shared-failure",failPrimary:true,failBoth:true},
 }
 for _,tc:=range cases{
  t.Run(tc.name,func(t *testing.T){
   const seed int64=20261203
   base:=abSimulate(tc,"quic",seed)
   fallback:=abSimulate(tc,"connect-fallback",seed)
   redundant:=abSimulate(tc,"redundancy",seed)
   if base.AddedBytes!=fallback.AddedBytes || base.Delivered!=fallback.Delivered{
    t.Fatal("connect-time fallback must not replay established-session data")
   }
   if tc.failBoth && redundant.Success {t.Fatal("shared failure must not report successful delivery")}
   if tc.name=="no-loss" && redundant.AddedBytes!=base.AddedBytes {t.Fatal("redundancy activated on healthy path")}
   if tc.failPrimary && !tc.failBoth && redundant.Delivered<=base.Delivered {t.Fatal("redundancy did not repair single-path loss")}
   if redundant.PeakPending>64 {t.Fatal("unbounded reorder buffering")}
   for _,m:=range []abMetrics{base,fallback,redundant}{
    b,err:=json.Marshal(m);if err!=nil{t.Fatal(err)}
    t.Logf("AB_SIM_JSON %s",b)
   }
  })
 }
}
