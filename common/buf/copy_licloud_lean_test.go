//go:build licloud_lean

package buf

import (
    "errors"
    "io"
    "testing"
    "time"
)
type liLeanCopyReader struct {
    called bool
    receiptCalls int
}
func (r *liLeanCopyReader) ReadMultiBuffer()(MultiBuffer,error){
    if r.called {return nil,io.EOF}
    r.called=true
    return MultiBuffer{FromBytes([]byte("actual-sampled-transport"))},nil
}
func (r *liLeanCopyReader) ReadMultiBufferTimeout(_ time.Duration)(MultiBuffer,error){
    return r.ReadMultiBuffer()
}
func (r *liLeanCopyReader) Interrupt(){}
func (r *liLeanCopyReader) LiOnWriteAccepted(int32)error {r.receiptCalls++;return errors.New("forbidden final writer callback")}
func (r *liLeanCopyReader) LiOnWriteFailed(error){r.receiptCalls++}
type liLeanCopySink struct {n int;fail error}
func (s *liLeanCopySink) WriteMultiBuffer(b MultiBuffer)error{
    s.n+=int(b.Len())
    ReleaseMulti(b)
    return s.fail
}
func (s *liLeanCopySink) Interrupt(){}
func TestLiCloudLeanBufCopyNeverInvokesStrictWriterReceipt(t *testing.T){
    r:=&liLeanCopyReader{}
    w:=&liLeanCopySink{}
    if err:=Copy(r,w);err!=nil{t.Fatal(err)}
    if w.n!=len("actual-sampled-transport")||r.receiptCalls!=0{
       t.Fatalf("lean buf.Copy ran strict callback or lost bytes: bytes=%d callbacks=%d",w.n,r.receiptCalls)
    }
    r=&liLeanCopyReader{}
    w=&liLeanCopySink{}
    if err:=CopyOnceTimeout(r,w,time.Second);err!=nil{t.Fatal(err)}
    if w.n!=len("actual-sampled-transport")||r.receiptCalls!=0{
        t.Fatalf("lean CopyOnceTimeout ran strict callback: bytes=%d callbacks=%d",w.n,r.receiptCalls)
    }
    r=&liLeanCopyReader{}
    w=&liLeanCopySink{fail:errors.New("closed socket")}
    if err:=Copy(r,w);err==nil||!IsWriteError(err) {t.Fatalf("writer failure semantics altered: %v",err)}
    if r.receiptCalls!=0 {t.Fatalf("callback unexpectedly ran on write failure: %d",r.receiptCalls)}
    t.Log("LICLOUD_LEAN_REAL_BUF_COPY_NO_FINAL_WRITER_CALLBACK=PASS")
}
