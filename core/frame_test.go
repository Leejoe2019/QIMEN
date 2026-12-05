package core
import("bytes";"testing")
func TestFirstArrivalAndOrdering(t *testing.T){
 var o Ordered;var b bytes.Buffer
 for _,f:=range []Frame{{1,[]byte("B")},{1,[]byte("duplicate")},{0,[]byte("A")},{0,[]byte("duplicate")},{2,[]byte("C")},{3,nil}}{
 if e:=o.Push(f,func(p []byte)error{_,e:=b.Write(p);return e});e!=nil{t.Fatal(e)}
 }
 if b.String()!="ABC"||!o.Ended{t.Fatalf("got %q",b.String())}
}
func TestBoundedWindow(t *testing.T){var o Ordered;if o.Push(Frame{Window,[]byte("bad")},func([]byte)error{return nil})==nil{t.Fatal("window accepted")}}
func TestWire(t *testing.T){var b bytes.Buffer;f:=Frame{7,[]byte("test")};if e:=WriteFrame(&b,f);e!=nil{t.Fatal(e)};g,e:=ReadFrame(&b);if e!=nil||g.Seq!=7||!bytes.Equal(g.Data,f.Data){t.Fatal(g,e)}}
