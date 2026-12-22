package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLegacyResume(t *testing.T) {
	base := t.TempDir()
	raw := make([]byte, 2*chunk+97)
	for i := range raw {
		raw[i] = byte(i % 251)
	}
	f := item{"sample.parquet", int64(len(raw)), fmt.Sprintf("%x", sha256.Sum256(raw))}
	files := []item{f}
	manifest, _ := json.Marshal(files)
	id := fmt.Sprintf("%x", sha256.Sum256(manifest))
	part := filepath.Join(base, f.Name+".pmbridge.part")
	log := []byte("PM1 " + f.Hash + "\n")
	for off := 0; off < 2*chunk; off += chunk {
		sum := sha256.Sum256(raw[off : off+chunk])
		log = append(log, sum[:]...)
	}
	log = append(log, 1, 2, 3) // interrupted journal write
	write := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(part, raw[:2*chunk+11])
	write(part+".sha256", log)
	wrongFile := f
	wrongFile.Hash = strings.Repeat("0", 64)
	for _, bad := range [][]item{{wrongFile}, {f, f}, {{Name: "../sample", Size: f.Size, Hash: f.Hash}}} {
		if _, err := receiveDestination(base, id, bad, false, true); err == nil {
			t.Fatal("accepted unsafe import")
		}
	}
	if _, err := destination(base, id, files, true); err == nil {
		t.Fatal("normal direct-mode guard bypassed")
	}
	var first atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hello":
			fmt.Fprint(w, "NS1")
		case "/manifest":
			w.Write(manifest)
		case "/block":
			off, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			first.CompareAndSwap(-1, int64(off))
			b := raw[off:min(off+chunk, len(raw))]
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			w.Header().Set("X-SHA256", fmt.Sprintf("%x", sha256.Sum256(b)))
			w.Write(b)
		}
	}))
	defer server.Close()
	p := peer{server.Client(), server.URL, "test"}
	for _, bad := range []int{-1, 1, 0} {
		// Use a separate destination for each case.
		dir := t.TempDir()
		saved := bytes.Clone(raw[:2*chunk+11])
		if bad >= 0 {
			saved[bad*chunk] ^= 1
		}
		tmp := filepath.Join(dir, filepath.Base(part))
		write(tmp, saved)
		write(tmp+".sha256", log)
		target, err := receiveDestination(dir, id, files, false, true)
		if err != nil {
			t.Fatal(err)
		}
		a := &App{state: initial()}
		a.state.Legacy = true
		a.state.Destination = target
		first.Store(-1)
		err = a.runReceive(context.Background(), p, dir, "receive", id, false)
		if bad == 0 {
			if err == nil || first.Load() != -1 {
				t.Fatal("unexpected network fallback")
			}
		} else {
			want := int64(2 * chunk)
			if bad == 1 {
				want = chunk
			}
			if err != nil || first.Load() != want {
				t.Fatalf("first offset %d, want %d, error %v", first.Load(), want, err)
			}
			got, err := os.ReadFile(filepath.Join(target, f.Name))
			if err != nil || !bytes.Equal(got, raw) {
				t.Fatal("output mismatch")
			}
		}
		for path, want := range map[string][]byte{tmp: saved, tmp + ".sha256": log} {
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatal("original modified")
			}
		}
	}
}
