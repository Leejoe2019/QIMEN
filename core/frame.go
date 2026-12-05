package core

import (
 "encoding/binary"
 "encoding/json"
 "errors"
 "io"
)
const Chunk=16384
const Window=128
type Frame struct{Seq uint64;Data []byte}
type Hello struct{ID string;Target string}
func WriteAll(w io.Writer,b []byte)error{for len(b)>0{n,e:=w.Write(b);if e!=nil{return e};if n==0{return io.ErrShortWrite};b=b[n:]};return nil}
func WriteHello(w io.Writer,h Hello)error{b,e:=json.Marshal(h);if e!=nil{return e};if len(b)>1024{return errors.New("hello too large")};var n [2]byte;binary.BigEndian.PutUint16(n[:],uint16(len(b)));if e=WriteAll(w,n[:]);e!=nil{return e};return WriteAll(w,b)}
func ReadHello(r io.Reader)(Hello,error){var h Hello;var n [2]byte;if _,e:=io.ReadFull(r,n[:]);e!=nil{return h,e};l:=int(binary.BigEndian.Uint16(n[:]));if l==0||l>1024{return h,errors.New("bad hello length")};b:=make([]byte,l);if _,e:=io.ReadFull(r,b);e!=nil{return h,e};return h,json.Unmarshal(b,&h)}
func WriteFrame(w io.Writer,f Frame)error{if len(f.Data)>Chunk{return errors.New("oversize")};var h [12]byte;binary.BigEndian.PutUint64(h[:8],f.Seq);binary.BigEndian.PutUint32(h[8:],uint32(len(f.Data)));if e:=WriteAll(w,h[:]);e!=nil{return e};return WriteAll(w,f.Data)}
func ReadFrame(r io.Reader)(Frame,error){var h [12]byte;if _,e:=io.ReadFull(r,h[:]);e!=nil{return Frame{},e};n:=binary.BigEndian.Uint32(h[8:]);if n>Chunk{return Frame{},errors.New("oversize")};f:=Frame{binary.BigEndian.Uint64(h[:8]),make([]byte,n)};_,e:=io.ReadFull(r,f.Data);return f,e}
// Ordered is used under a single session lock. Duplicate frames never reach the target.
type Ordered struct{Next uint64;pending map[uint64][]byte;Ended bool}
func(o *Ordered)Push(f Frame,write func([]byte)error)error{
 if f.Seq<o.Next{return nil};if o.Ended{return errors.New("stream ended")}
 if f.Seq-o.Next>=Window{return errors.New("reorder window exceeded")}
 if o.pending==nil{o.pending=make(map[uint64][]byte)}
 if _,ok:=o.pending[f.Seq];ok{return nil}
 o.pending[f.Seq]=f.Data
 for {b,ok:=o.pending[o.Next];if !ok{break};if e:=write(b);e!=nil{return e};delete(o.pending,o.Next);o.Next++;if len(b)==0{o.Ended=true;break}}
 return nil
}
