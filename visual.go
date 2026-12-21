package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const compareWindow = 90 * time.Second

var stoppedPair = errors.New("配對已拒絕、逾時或連線中斷。請重新發起配對。")

// Each decision belongs to a single local dialog, never to a displayed number.
type comparison struct {
	ID, Peer, Digits string
	Until            int64
	Accepted         bool
	answer           chan bool
}

func (a *App) decide(id string, yes bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.state.Compare
	if p == nil || p.ID != id || p.Accepted || time.Now().UnixMilli() >= p.Until {
		return stoppedPair
	}
	p.Accepted = true
	p.answer <- yes
	return nil
}

// Commit before seeing the other nonce. Bind both to the current TLS
// exporter. Neither side picks the check digits or sends them on the wire.
func digits(cs tls.ConnectionState, opening, challenge [32]byte) (string, error) {
	contextBytes := append(opening[:], challenge[:]...)
	b, e := cs.ExportKeyingMaterial("EXPORTER-Nagi-compare-v1", contextBytes, 8)
	if e != nil {
		return "", e
	}
	return fmt.Sprintf("%06d", binary.BigEndian.Uint64(b)%1000000), nil
}

func (a *App) compare(ctx context.Context, c *tls.Conn, reader io.Reader, number string, server bool, secret string, window time.Duration) (string, error) {
	end := time.Now().Add(window)
	if e := c.SetDeadline(end); e != nil {
		return "", e
	}
	ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	p := &comparison{ID: token(12), Digits: number, Peer: ip, Until: end.UnixMilli(), answer: make(chan bool, 1)}
	a.mu.Lock()
	if a.state.Compare != nil || ctx.Err() != nil {
		a.mu.Unlock()
		return "", stoppedPair
	}
	a.state.Compare = p
	a.mu.Unlock()
	defer a.update(func(s *State) {
		if s.Compare == p {
			s.Compare = nil
		}
	})
	// Detect peer rejection even while the local dialog is open.
	read := make(chan string, 1)
	go func() {
		n := 16
		if server {
			n = 1
		}
		b := make([]byte, n)
		if _, e := io.ReadFull(reader, b); e != nil {
			read <- ""
			return
		}
		read <- string(b)
	}()
	timer := time.NewTimer(time.Until(end))
	defer timer.Stop()
	var local bool
	var remote string
	for !local || remote == "" {
		select {
		case <-ctx.Done():
			return "", stoppedPair
		case <-timer.C:
			return "", stoppedPair
		case ok := <-p.answer:
			if !ok {
				return "", stoppedPair
			}
			local = true
			if !server {
				if _, e := c.Write([]byte{1}); e != nil {
					return "", stoppedPair
				}
			}
		case remote = <-read:
			if remote == "" || server && remote != "\x01" {
				return "", stoppedPair
			}
		}
	}
	if ctx.Err() != nil || !time.Now().Before(end) {
		return "", stoppedPair
	}
	if server {
		a.mu.Lock()
		d := a.grant(ip, secret)
		a.mu.Unlock()
		if d == nil {
			return "", stoppedPair
		}
		if _, e := io.WriteString(c, secret); e != nil {
			_ = a.revoke(d.ID)
			return "", stoppedPair
		}
		return "", nil
	}
	return remote, nil
}

// One in-flight negotiation per share. Hijacked sockets are explicitly
// closed on stop and joined before the sender can start another share.
type pairGate struct {
	mu             sync.Mutex
	active, closed bool
	next           time.Time
	wg             sync.WaitGroup
}

func (g *pairGate) stop() { g.mu.Lock(); g.closed = true; g.mu.Unlock(); g.wg.Wait() }
func (g *pairGate) serve(ctx context.Context, a *App, w http.ResponseWriter, r *http.Request, secret string) {
	if r.Method != "POST" || r.ContentLength != 32 || r.TLS == nil || r.ProtoMajor != 1 {
		http.Error(w, "Invalid", 400)
		return
	}
	g.mu.Lock()
	if g.active || g.closed || time.Now().Before(g.next) {
		g.mu.Unlock()
		http.Error(w, "Busy", 429)
		return
	}
	g.active = true
	g.next = time.Now().Add(4 * time.Second)
	g.wg.Add(1)
	g.mu.Unlock()
	defer func() { g.mu.Lock(); g.active = false; g.mu.Unlock(); g.wg.Done() }()
	var commit, opening, challenge [32]byte
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(6 * time.Second))
	if _, e := io.ReadFull(r.Body, commit[:]); e != nil {
		return
	}
	conn, buf, e := http.NewResponseController(w).Hijack()
	if e != nil {
		return
	}
	defer conn.Close()
	c, ok := conn.(*tls.Conn)
	if !ok {
		return
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	rand.Read(challenge[:])
	if _, e = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: nagi-compare/1\r\n\r\n"); e != nil {
		return
	}
	if _, e = c.Write(challenge[:]); e != nil {
		return
	}
	if _, e = io.ReadFull(buf, opening[:]); e != nil || sha256.Sum256(opening[:]) != commit {
		return
	}
	number, e := digits(*r.TLS, opening, challenge)
	if e != nil {
		return
	}
	_, e = a.compare(ctx, c, buf, number, true, secret, compareWindow)
	a.update(func(s *State) {
		if e != nil {
			s.PairNote = stoppedPair.Error()
		} else {
			s.PairNote = "雙方已確認。接收端可以預覽清單。"
		}
	})
}

func endpoint(address string) (string, string, error) {
	ip, p, has := strings.Cut(address, ":")
	if !has {
		p = port
	}
	n, e := strconv.ParseUint(p, 10, 16)
	if !validIP(ip) || e != nil || n < 1024 {
		return "", "", errors.New("請選擇傳送端，或輸入傳送端顯示的私人 IPv4 位址與連接埠。")
	}
	return ip, strconv.Itoa(int(n)), nil
}

// During this initial, untrusted connection only random handshake data is
// exchanged before human approval. Pin the observed certificate for all
// subsequent manifest and file requests using the existing transfer client.
func (a *App) negotiate(ctx context.Context, ip, target string) (string, error) {
	addr := net.JoinHostPort(ip, target)
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 7 * time.Second}, Config: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}}
	conn, e := d.DialContext(ctx, "tcp4", addr)
	if e != nil {
		return "", errors.New("無法連到傳送端。請確認已開始分享、位址正確，且熱點允許裝置互連。")
	}
	c := conn.(*tls.Conn)
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	var opening, challenge [32]byte
	rand.Read(opening[:])
	commit := sha256.Sum256(opening[:])
	if _, e = fmt.Fprintf(c, "POST /pair HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: nagi-compare/1\r\nContent-Length: 32\r\n\r\n", addr); e != nil {
		return "", stoppedPair
	}
	if _, e = c.Write(commit[:]); e != nil {
		return "", stoppedPair
	}
	b := bufio.NewReaderSize(c, 2048)
	line, e := b.ReadSlice('\n')
	if e != nil {
		return "", stoppedPair
	}
	if strings.HasPrefix(string(line), "HTTP/1.1 429") {
		return "", errors.New("傳送端正在配對，請稍候幾秒再試。")
	}
	if string(line) != "HTTP/1.1 101 Switching Protocols\r\n" {
		return "", errors.New("請確認兩台都使用新版 Nagi，且傳送端已選擇雙端確認。")
	}
	for _, want := range []string{"Connection: Upgrade\r\n", "Upgrade: nagi-compare/1\r\n", "\r\n"} {
		l, e := b.ReadSlice('\n')
		if e != nil || string(l) != want {
			return "", stoppedPair
		}
	}
	if _, e = io.ReadFull(b, challenge[:]); e != nil {
		return "", stoppedPair
	}
	if _, e = c.Write(opening[:]); e != nil {
		return "", stoppedPair
	}
	cs := c.ConnectionState()
	number, e := digits(cs, opening, challenge)
	if e != nil {
		return "", e
	}
	secret, e := a.compare(ctx, c, b, number, false, "", compareWindow)
	if e != nil {
		return "", e
	}
	code := fingerprint(cs.PeerCertificates[0].Raw) + secret
	parsed, _, err := parsePairing(code)
	if err != nil || len(parsed) != 32 {
		return "", stoppedPair
	}
	return parsed, nil
}
