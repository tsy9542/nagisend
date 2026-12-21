package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func waitPair(t *testing.T, a *App) (string, string) {
	t.Helper()
	var id, num string
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		a.update(func(s *State) {
			if s.Compare != nil {
				id = s.Compare.ID
				num = s.Compare.Digits
			}
		})
		if id != "" {
			return id, num
		}
	}
	t.Fatal("no confirmation dialog")
	return "", ""
}

func TestVisualPairing(t *testing.T) {
	for _, decision := range []string{"both", "senderRejects", "receiverRejects", "cancel"} {
		t.Run(decision, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "測試.txt"), []byte("private"), 0600); err != nil {
				t.Fatal(err)
			}
			sender, receiver := &App{state: initial()}, &App{state: initial()}
			sender.state.Visual = true
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			stopped := make(chan error, 1)
			go func() { stopped <- sender.share(ctx, dir, "127.0.0.1") }()
			defer func() {
				cancel()
				select {
				case <-stopped:
				case <-time.After(5 * time.Second):
					t.Error("sender did not stop")
				}
			}()
			var addr string
			for addr == "" && ctx.Err() == nil {
				sender.update(func(s *State) {
					if s.Code != "" {
						t.Error("manual credential exposed")
					}
					addr = s.Address
				})
				time.Sleep(10 * time.Millisecond)
			}
			target := port
			if addr != "127.0.0.1" {
				_, p, e := net.SplitHostPort(addr)
				if e != nil {
					t.Fatal(e)
				}
				target = p
			}
			type result struct {
				code string
				err  error
			}
			ch := make(chan result, 1)
			sub, abort := context.WithCancel(ctx)
			defer abort()
			go func() { code, e := receiver.negotiate(sub, "127.0.0.1", target); ch <- result{code, e} }()
			sid, sn := waitPair(t, sender)
			rid, rn := waitPair(t, receiver)
			if len(sn) != 6 || sn != rn {
				t.Fatal("digits do not match")
			}
			if sender.decide("stale", true) == nil {
				t.Fatal("stale approval")
			}
			base := "https://127.0.0.1:" + target
			cli := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
			defer cli.CloseIdleConnections()
			res, e := cli.Get(base + "/manifest")
			if e != nil {
				t.Fatal(e)
			}
			res.Body.Close()
			if res.StatusCode != 403 {
				t.Fatal("anonymous manifest access")
			}
			if decision == "cancel" {
				abort()
			} else {
				if e = sender.decide(sid, decision != "senderRejects"); e != nil {
					t.Fatal(e)
				}
				if sender.decide(sid, true) == nil {
					t.Fatal("duplicate approval")
				}
				if decision != "senderRejects" {
					select {
					case <-ch:
						t.Fatal("premature response")
					case <-time.After(65 * time.Millisecond):
					}
					if e = receiver.decide(rid, decision == "both"); e != nil {
						t.Fatal(e)
					}
				}
			}
			select {
			case got := <-ch:
				if decision != "both" {
					if got.code != "" || got.err == nil {
						t.Fatal("failure released a credential")
					}
					return
				}
				if got.err != nil || len(got.code) != 32 {
					t.Fatalf("negotiation error: %v", got.err)
				}
				p := peer{client(got.code), base, got.code[16:]}
				defer p.cli.CloseIdleConnections()
				if files, _, e := p.catalog(ctx); e != nil || len(files) != 1 {
					t.Fatal("manifest unavailable after approvals", e)
				}
				var id string
				sender.update(func(s *State) { id = s.Devices[0].ID })
				if sender.revoke(id) != nil {
					t.Fatal("revoke")
				}
				if _, _, e := p.catalog(ctx); e == nil {
					t.Fatal("revoked token read catalog")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("pair hung")
			}
		})
	}
}

func TestVisualExpiry(t *testing.T) {
	cert, _, e := identity("127.0.0.1")
	if e != nil {
		t.Fatal(e)
	}
	ln, e := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	done := make(chan error, 1)
	a := &App{}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		c := conn.(*tls.Conn)
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if err = c.Handshake(); err != nil {
			done <- err
			return
		}
		_, err = a.compare(context.Background(), c, c, "123456", true, token(10), 350*time.Millisecond)
		done <- err
	}()
	c, e := tls.Dial("tcp4", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	id, _ := waitPair(t, a)
	if _, e = c.Write([]byte{1}); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e == nil {
		t.Fatal("expiry accepted")
	}
	if a.decide(id, true) == nil || a.state.Compare != nil {
		t.Fatal("expired confirmation remained active")
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	var secret [16]byte
	if n, _ := c.Read(secret[:]); n != 0 {
		t.Fatal(fmt.Sprintf("received %d bytes after expiry", n))
	}
}
