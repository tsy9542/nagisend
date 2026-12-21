package main

import (
	"context"
	"embed"

	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

//go:embed fonts/*
var assets embed.FS

type request struct {
	Visual                          bool
	ID, Action, Mode, IP, Code, Dir string
}

func lastFolder(path string) string {
	root, e := os.UserConfigDir()
	if e != nil {
		return ""
	}
	pathfile := filepath.Join(root, "NagiSend", "destination.txt")
	if path != "" {
		if os.MkdirAll(filepath.Dir(pathfile), 0700) == nil {
			_ = os.WriteFile(pathfile, []byte(path), 0600)
		}
		return path
	}
	b, e := os.ReadFile(pathfile)
	if e != nil {
		return ""
	}
	if _, e := splitDir(string(b)); e != nil {
		return ""
	}
	return string(b)
}
func (a *App) start(q request) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state.Busy {
		return errors.New("已有任務進行中")
	}
	paths := strings.Split(q.Dir, "\n")
	if q.Mode != "send" && len(paths) > 1 {
		return errors.New("請指定單一收件目錄")
	}
	for i, p := range paths {
		clean, e := splitDir(p)
		if e != nil {
			return e
		}
		paths[i] = clean
	}
	dir := strings.Join(paths, "\n")

	var code, target string
	visual := q.Visual
	address := q.IP
	if q.Mode == "receive" || q.Mode == "test" {
		ip, p, e := endpoint(address)
		if e != nil {
			return e
		}
		q.IP = ip
		if visual {
			target = p
			if q.Mode == "receive" {
				if q.ID == "" || q.ID != a.pairedID || address != a.pairedAddress || a.pairedCode == "" {
					return errors.New("請重新發起配對並確認清單")
				}
				code = a.pairedCode
			}
		} else {
			code, target, e = parsePairing(q.Code)
			if e != nil {
				return e
			}
		}
	} else if q.Mode == "send" {
		if !validIP(q.IP) {
			return errors.New("請選擇傳送端的私人 IPv4 位址")
		}
	} else if q.Mode != "verify" {
		return errors.New("未知模式")
	}
	a.pairedID, a.pairedAddress, a.pairedCode = "", "", ""
	a.state = initial()
	a.state.Mode = q.Mode
	a.state.Visual = visual
	if q.Mode == "test" {
		a.state.Address = address
	}
	a.state.Stage = "準備中"
	a.state.Path = dir
	a.state.Busy = true
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	go func() {
		var err error
		switch q.Mode {
		case "send":
			err = a.share(ctx, dir, q.IP)
		case "verify":
			err = a.runReceive(ctx, peer{}, dir, q.Mode, "")
		default:
			if visual && q.Mode == "test" {
				a.say("連線中", "正在向傳送端發出配對請求。")
				code, err = a.negotiate(ctx, q.IP, target)
				if err != nil {
					break
				}
				a.say("雙方已確認", "正在讀取檔案清單。")
			}
			p := peer{client(code), "https://" + net.JoinHostPort(q.IP, target), code[16:]}
			defer p.cli.CloseIdleConnections()
			err = a.runReceive(ctx, p, dir, q.Mode, q.ID)
		}
		paused := ctx.Err() != nil
		cancel()
		a.update(func(s *State) {
			if err == nil && !paused && visual && q.Mode == "test" {
				a.pairedCode, a.pairedID, a.pairedAddress = code, s.ID, address
			}
			s.Busy = false
			s.Code = ""
			if paused {
				s.Stage = "已暫停"
				s.Note = "已保留檔案。請選原本的資料夾再啟動。"
			} else if err != nil {
				s.Stage = "需要處理"
				s.Note = err.Error()
			}
		})
	}()
	return nil
}
func main() {
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		log.Fatal(e)
	}
	key := token(20)
	addr := ln.Addr().String()
	base := "http://" + addr
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, "Downloads")
	a := &App{state: initial()}
	picker := make(chan struct{}, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Host != addr {
			http.Error(w, "local only", 403)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		if r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/fonts/") && strings.HasSuffix(r.URL.Path, ".woff2") {
			http.FileServer(http.FS(assets)).ServeHTTP(w, r)
			return
		}
		if r.Method == "GET" && r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, page)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/api" || r.Header.Get("X-Session") != key || r.Header.Get("Origin") != base {
			http.Error(w, "denied", 403)
			return
		}
		var q request
		if json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&q) != nil {
			http.Error(w, "Bad JSON", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		write := func(v any) { json.NewEncoder(w).Encode(v) }
		var err error
		switch q.Action {
		case "init":
			write(map[string]any{"args": strings.Join(os.Args[1:], "\n"), "ips": addresses(), "dir": dir, "last": lastFolder("")})
			return
		case "near":
			list, e := nearby()
			if e != nil {
				write(map[string]string{"error": e.Error()})
			} else {
				write(list)
			}
			return
		case "state":
			a.update(func(s *State) { write(s) })
			return
		case "approve", "reject":
			err = a.decide(q.ID, q.Action == "approve")
		case "start":
			err = a.start(q)
		case "pause":
			a.update(func(s *State) {
				if s.Busy {
					a.cancel()
				}
			})
		case "pick", "file":
			select {
			case picker <- struct{}{}:
				defer func() { <-picker }()
			default:
				write(map[string]string{"error": "選擇視窗已開啟，請用 Alt + Tab 切換至 Nagi。"})
				return
			}
			if e := http.NewResponseController(w).SetWriteDeadline(time.Time{}); e != nil {
				write(map[string]string{"error": e.Error()})
				return
			}
			var path string
			path, err = pick(q.Action == "file")
			if err == nil {
				write(map[string]string{"path": path})
				return
			}
		case "open":
			a.update(func(s *State) {
				if s.Path != "" {
					path, _, _ := strings.Cut(s.Path, "\n")
					if st, e := os.Stat(path); e == nil {
						if !st.IsDir() {
							path = filepath.Dir(path)
						}
						folder(path)
					}
				}
			})
		case "quit":
			a.update(func(s *State) {
				if s.Busy {
					err = errors.New("請先暫停任務")
				} else {
					go func() { time.Sleep(time.Second); os.Exit(0) }()
				}
			})
		default:
			err = errors.New("未知指令")
		}
		if err != nil {
			write(map[string]string{"error": err.Error()})
			return
		}
		write(map[string]bool{"ok": true})
	})
	url := base + "/#" + key
	fmt.Println("Nagi 1.3.1 | Keep this window open.\nIf the browser does not open, paste this private URL into your browser:\n" + url)
	show(url)
	log.Fatal((&http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second}).Serve(ln))
}
