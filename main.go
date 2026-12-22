package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var page string

const port = "49276"
const chunk = 16 << 20
const reserve = 64 << 20

type item struct {
	Name string
	Size int64
	Hash string
}

type State struct {
	Devices               []*device
	AutoStop, AutoStopped bool
	Destination           string
	Legacy                bool
	Direct                bool
	Compare               *comparison
	PairNote, Address     string
	Visual                bool

	ID                                string
	Busy                              bool
	Mode, Stage, Note, Path, IP, Code string
	Sizes                             []item
	Done, Checked                     []int64
	Labels                            []string
	Free                              int64
}
type App struct {
	grants                              *grants
	choosing, quitting                  bool
	pairedCode, pairedAddress, pairedID string

	mu     sync.Mutex
	state  State
	cancel context.CancelFunc
}

func (a *App) update(fn func(*State)) { a.mu.Lock(); defer a.mu.Unlock(); fn(&a.state) }
func initial() State {
	files := []item{}
	return State{Stage: "待命", Sizes: files, Done: make([]int64, len(files)), Checked: make([]int64, len(files)), Labels: make([]string, len(files)), Free: -1}
}
func (a *App) say(stage, note string) { a.update(func(s *State) { s.Stage = stage; s.Note = note }) }
func (a *App) progress(i int, n int64, label string) {
	a.update(func(s *State) { s.Done[i] = n; s.Labels[i] = label })
}
func (a *App) check(i int, n int64) { a.update(func(s *State) { s.Checked[i] = n }) }
func splitDir(dir string) (string, error) {
	dir = strings.Trim(strings.TrimSpace(dir), "\"")
	if !filepath.IsAbs(dir) || strings.HasPrefix(dir, `\\`) {
		return "", errors.New("請選本機磁碟的完整路徑")
	}
	dir = filepath.Clean(dir)
	return dir, nil
}

type adapter struct{ IP, Name string }

func addresses() []adapter {
	ips := []adapter{}
	list, _ := net.Interfaces()
	for _, nic := range list {
		if nic.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := nic.Addrs()
		for _, v := range addrs {
			if n, ok := v.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsPrivate() {
				ips = append(ips, adapter{n.IP.String(), nic.Name})
			}
		}
	}
	wifi := func(a adapter) bool {
		v := strings.ToLower(a.Name)
		return strings.Contains(v, "wi-fi") || strings.Contains(v, "wlan") || strings.Contains(v, "無線")
	}
	sort.SliceStable(ips, func(i, j int) bool { return wifi(ips[i]) && !wifi(ips[j]) })
	return ips
}
func validIP(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && ip.IsPrivate() && ip.String() == s
}
func token(n int) string {
	v := make([]byte, n)
	if _, e := rand.Read(v); e != nil {
		panic(e)
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(v)
}
func fingerprint(der []byte) string {
	d := sha256.Sum256(der)
	return base32.StdEncoding.EncodeToString(d[:10])
}
func identity(ip string) (tls.Certificate, string, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour), IPAddresses: []net.IP{net.ParseIP(ip)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, fingerprint(der) + token(10), err
}
func inspect(p string, f item) (os.FileInfo, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if linked(st) || !st.Mode().IsRegular() || st.Size() != f.Size {
		return nil, fmt.Errorf("%s 的格式或大小不符。請核對原檔，既有檔案不會被覆蓋", p)
	}
	return st, nil
}
func (a *App) share(ctx context.Context, dir, ip string) error {
	ln, err := listenShare(ip)
	if err != nil {
		return err
	}
	defer ln.Close()
	dir, files, err := a.scan(ctx, dir)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(files)
	if len(payload) > limit {
		return errors.New("清單超過 8 MiB")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	stamps := make([]os.FileInfo, len(files))
	for i, f := range files {
		st, e := inspect(filepath.Join(dir, f.Name), f)
		if e != nil {
			return e
		}
		stamps[i] = st
	}
	cert, code, err := identity(ip)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	n := ln.Addr().(*net.TCPAddr).Port
	a.update(func(s *State) {
		a.grants = &grants{ctx: ctx, prefix: code[:16], manual: code[16:], port: n}
		s.Address = ip
		if strconv.Itoa(n) != port {
			s.Address = net.JoinHostPort(ip, strconv.Itoa(n))
		}
		if !s.Visual {
			s.Code = pairingText(code, n)
		}
		s.IP = ip
		s.Stage = "等待連線"
		s.Note = "在接收端輸入傳送端 IP 與完整配對碼。請保持分享視窗開啟。"
	})
	g := a.grants
	defer a.update(func(s *State) {
		for _, d := range s.Devices {
			d.cancel()
		}
		s.Devices = nil
		a.grants = nil
	})
	visual := a.state.Visual
	if visual {
		a.say("等待配對", "請在接收端選擇這台電腦並發起配對。")
	}
	gate := new(pairGate)
	defer gate.stop()
	go announce(ctx, ip, n)
	var single sync.RWMutex
	stopped := false
	pool := make(chan []byte, 3)
	for range cap(pool) {
		pool <- make([]byte, chunk)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if visual && r.URL.Path == "/pair" {
			gate.serve(ctx, a, w, r, token(10))
			return
		}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		var d *device
		if r.Method == "GET" && r.ContentLength == 0 {
			d = a.authorize(g, ip, r.Header.Get("Authorization"))
		}
		if d == nil || d.ctx.Err() != nil {
			http.Error(w, "Denied", 403)
			return
		}
		if r.URL.Path == "/hello" {
			fmt.Fprint(w, "NS1")
			return
		}
		if r.URL.Path == "/manifest" {
			w.Write(payload)
			return
		}
		var buf []byte
		select {
		case buf = <-pool:
			defer func() { pool <- buf }()
		default:
			http.Error(w, "Busy", 503)
			return
		}
		single.RLock()
		defer single.RUnlock()
		if stopped {
			return
		}
		idx, e := strconv.Atoi(r.URL.Query().Get("i"))
		if e != nil || idx < 0 || idx >= len(files) {
			http.NotFound(w, r)
			return
		}
		f := files[idx]
		if r.URL.Path == "/ack" {
			a.acknowledge(d, idx)
			return
		}
		off, e := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
		if r.URL.Path != "/block" || e != nil || off < 0 || off >= f.Size || off%chunk != 0 {
			http.Error(w, "Invalid", 400)
			return
		}
		path := filepath.Join(dir, f.Name)
		st, e := inspect(path, f)
		if e != nil || !os.SameFile(st, stamps[idx]) || !st.ModTime().Equal(stamps[idx].ModTime()) {
			http.Error(w, "Source changed", 409)
			return
		}
		file, e := root.Open(filepath.FromSlash(f.Name))
		if e != nil {
			http.Error(w, "Open failed", 409)
			return
		}
		defer file.Close()
		if info, e := file.Stat(); e != nil || !os.SameFile(info, stamps[idx]) {
			http.Error(w, "Source changed", 409)
			return
		}
		b := buf[:min(int64(chunk), f.Size-off)]
		if _, e = file.ReadAt(b, off); e != nil {
			http.Error(w, "Read failed", 409)
			return
		}
		a.say("傳送中", "以接收端驗證結果為準。請勿移動或修改原檔。")
		if after, se := file.Stat(); se != nil || after.Size() != f.Size || !after.ModTime().Equal(stamps[idx].ModTime()) {
			http.Error(w, "Source changed", 409)
			return
		}
		w.Header().Set("X-SHA256", fmt.Sprintf("%x", sha256.Sum256(b)))
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.Header().Set("Content-Type", "application/octet-stream")
		for len(b) > 0 {
			if d.ctx.Err() != nil {
				return
			}
			n, e := w.Write(b[:min(1<<20, len(b))])
			if e != nil {
				return
			}
			b = b[n:]
			off += int64(n)
			a.progress(idx, off, "已送出")
		}
		if off == f.Size {
			a.say("等待接收端驗證", "已送出 "+f.Name+"，驗證期間沒有網路流量是正常的。")
		}
	})
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 8 * time.Second, WriteTimeout: 150 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 8192}
	go func() { <-ctx.Done(); srv.Close() }()
	err = srv.Serve(tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}))
	single.Lock()
	stopped = true
	single.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

var wrong = errors.New("配對碼或傳送端 IP 不符，請重新輸入目前畫面上的資料")

func client(code string) *http.Client {
	// The ephemeral self-signed endpoint is authenticated by the out-of-band
	// certificate fingerprint, before the authorization header can be sent.
	tc := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 || subtle.ConstantTimeCompare([]byte(fingerprint(cs.PeerCertificates[0].Raw)), []byte(code[:16])) != 1 {
			return wrong
		}
		return nil
	}}
	return &http.Client{Timeout: 145 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, DialContext: (&net.Dialer{Timeout: 6 * time.Second}).DialContext, TLSHandshakeTimeout: 7 * time.Second, ResponseHeaderTimeout: 20 * time.Second, DisableCompression: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type peer struct {
	cli          *http.Client
	base, secret string
}

func (p peer) get(ctx context.Context, path string) (*http.Response, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", p.base+path, nil)
	if e != nil {
		return nil, e
	}
	req.Header.Set("Authorization", "Bearer "+p.secret)
	return p.cli.Do(req)
}
func (p peer) hello(ctx context.Context) error {
	r, e := p.get(ctx, "/hello")
	if e != nil {
		if errors.Is(e, wrong) {
			return wrong
		}
		return errors.New("無法連到傳送端。確認傳送端已分享、兩台在同一個熱點、Wi-Fi IP 正確，且傳送端防火牆允許本程式。手機可能隔離裝置，請試家用路由器。")
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 5))
	if r.StatusCode != 200 || string(b) != "NS1" {
		return wrong
	}
	return nil
}
