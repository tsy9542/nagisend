package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTransfer(t *testing.T) {
	src := t.TempDir()
	dst := t.TempDir()
	var files []item
	for i, n := range []int{chunk*4 + 713, 125, 3524, 0} {
		b := make([]byte, n)
		for j := range b {
			b[j] = byte(j % 251)
		}
		f := item{fmt.Sprintf("%d.bin", i), int64(n), fmt.Sprintf("%x", sha256.Sum256(b))}
		if err := os.WriteFile(filepath.Join(src, f.Name), b, 0600); err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	a := &App{state: initial()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.share(ctx, src, "127.0.0.1") }()
	var code string
	for i := 0; i < 500 && code == ""; i++ {
		time.Sleep(time.Millisecond * 20)
		a.update(func(s *State) { code = s.Code })
	}
	if code == "" {
		t.Fatal("no server")
	}
	defer func() { cancel(); <-done }()
	code, targetPort, parseErr := parsePairing(code)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	p := peer{client(code), "https://127.0.0.1:" + targetPort, code[16:]}
	defer p.cli.CloseIdleConnections()
	if e := p.hello(ctx); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []peer{{client(strings.Repeat("Z", 24)), p.base, p.secret}, {p.cli, p.base, "incorrect"}} {
		if e := bad.hello(ctx); !errors.Is(e, wrong) {
			t.Fatal(e)
		}
	}
	r, e := p.get(ctx, "/block?i=-1&offset=0")
	if e != nil || r.StatusCode != http.StatusNotFound {
		t.Fatal(e)
	}
	r.Body.Close()
	files, _, err := p.catalog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dst, files[0].Name)
	receiver := &App{state: initial()}
	receiver.load(files)
	sub, stop := context.WithCancel(ctx)
	go func() {
		for sub.Err() == nil {
			receiver.update(func(s *State) {
				if s.Done[0] > chunk+chunk/2 {
					stop()
				}
			})
			time.Sleep(time.Millisecond)
		}
	}()
	if e := receiver.receive(sub, p, dst, true); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	tmp := target + ".nagisend.part"
	st, e := os.Stat(tmp)
	if e != nil || st.Size() < chunk || st.Size() >= files[0].Size {
		t.Fatal("interruption", e)
	}
	if _, e = os.Stat(target); !os.IsNotExist(e) {
		t.Fatal("premature publication")
	}
	journal := tmp + ".sha256"
	// Corrupt a committed block and simulate an incomplete write to the journal.
	handle, e := os.OpenFile(tmp, os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	handle.WriteAt([]byte{254}, st.Size()-5)
	handle.Close()
	handle, _ = os.OpenFile(journal, os.O_WRONLY|os.O_APPEND, 0600)
	io.WriteString(handle, "torn")
	handle.Close()
	if e := receiver.receive(ctx, p, dst, true); e != nil {
		t.Fatal(e)
	}
	for i, f := range files {
		b, e := os.ReadFile(filepath.Join(dst, f.Name))
		if e != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != f.Hash || receiver.state.Checked[i] != f.Size {
			t.Fatal(i, e)
		}
	}
	if e := receiver.receive(ctx, peer{}, dst, false); e != nil {
		t.Fatal(e)
	}
	handle, _ = os.OpenFile(target, os.O_WRONLY, 0600)
	handle.WriteAt([]byte{111}, 0)
	handle.Close()
	if e := receiver.receive(ctx, p, dst, true); e == nil {
		t.Fatal("bad final ignored")
	}
	h, _ := os.Open(target)
	defer h.Close()
	data := make([]byte, 1)
	h.Read(data)
	if data[0] != 111 {
		t.Fatal("overwritten")
	}
	if e := os.WriteFile(filepath.Join(filepath.Dir(src), files[1].Name), []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := receiver.receive(ctx, p, t.TempDir(), true); e == nil {
		t.Fatal("modified source accepted")
	}
}
func TestSafety(t *testing.T) {
	for _, v := range []string{"8.8.8.8", "localhost", "127.0.0.1", "192.168.1.1:80"} {
		if validIP(v) {
			t.Fatal(v)
		}
	}
	for _, v := range []string{"192.168.1.1", "172.20.10.2", "10.0.1.2"} {
		if !validIP(v) {
			t.Fatal(v)
		}
	}
	p := t.TempDir()
	release, e := lock(p)
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	if _, e = lock(p); e == nil {
		t.Fatal("double receiver")
	}
	a := App{state: initial()}
	if e = a.space(p, 1<<60); e == nil {
		t.Fatal("no free space check")
	}
}

func TestCatalog(t *testing.T) {
	f := item{"測試/空白 a.txt", 0, fmt.Sprintf("%x", sha256.Sum256(nil))}
	if validate([]item{f}) != nil {
		t.Fatal(f)
	}
	for _, n := range []string{"../escape", "/root", "a\\..\\b", "C:/bad", "a:ads", "NUL.dat", "x/.nagisend.json", "x./a", "測試/空白 A.txt", "測試", "測試/空白 a.txt/n"} {
		g := f
		g.Name = n
		if validate([]item{f, g}) == nil {
			t.Fatal(n)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "月.txt")
	if e := os.WriteFile(path, nil, 0600); e != nil {
		t.Fatal(e)
	}
	a := App{}
	_, l, e := a.scan(context.Background(), path)
	if e != nil || len(l) != 1 || l[0].Hash != f.Hash || l[0].Name != "月.txt" {
		t.Fatal(l, e)
	}
}

func TestMultiple(t *testing.T) {
	d := t.TempDir()
	names := []string{filepath.Join(d, "一.txt"), filepath.Join(d, "二.txt")}
	for _, n := range names {
		if err := os.WriteFile(n, []byte("hello"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	a := &App{}
	_, l, e := a.scan(context.Background(), strings.Join(names, "\n"))
	if e != nil || len(l) != 2 {
		t.Fatal(l, e)
	}
	if _, _, e = a.scan(context.Background(), names[0]+"\n"+names[0]); e == nil {
		t.Fatal("duplicate")
	}
}
func BenchmarkBlockSHA256(b *testing.B) {
	data := make([]byte, chunk)
	b.SetBytes(chunk)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sha256.Sum256(data)
	}
}
