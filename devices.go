package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"
)

// Only public fields are sent to the local panel. IP is a routing hint,
// never a replacement for the independent bearer credential.
type device struct {
	ID, IP, Since string
	Verified      int
	key           string
	ack           map[int]bool
	ctx           context.Context
	cancel        context.CancelFunc
}
type grants struct {
	ctx            context.Context
	prefix, manual string
	port           int
	timer          *time.Timer
	epoch          int
}

// Called under a.mu for a single share generation.
func (a *App) grant(ip, key string) *device {
	g := a.grants
	if g == nil || g.ctx.Err() != nil || len(a.state.Devices) >= 32 {
		return nil
	}
	ctx, cancel := context.WithCancel(g.ctx)
	d := &device{token(10), ip, time.Now().Format("15:04:05"), 0, key, map[int]bool{}, ctx, cancel}
	a.state.Devices = append(a.state.Devices, d)
	a.stopIfComplete()
	return d
}
func (a *App) authorize(g *grants, ip, auth string) *device {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.grants != g || g.ctx.Err() != nil {
		return nil
	}
	matches := func(k string) bool { return subtle.ConstantTimeCompare([]byte(auth), []byte("Bearer "+k)) == 1 }
	for _, d := range a.state.Devices {
		if matches(d.key) && ip == d.IP {
			return d
		}
	}
	if !a.state.Visual && len(a.state.Devices) == 0 && matches(g.manual) {
		return a.grant(ip, g.manual)
	}
	return nil
}
func (a *App) revoke(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, g := &a.state, a.grants
	for i, d := range s.Devices {
		if d.ID != id || g == nil {
			continue
		}
		d.cancel()
		s.Devices = append(s.Devices[:i], s.Devices[i+1:]...)
		if !s.Visual {
			g.manual = token(10)
			s.Code = pairingText(g.prefix+g.manual, g.port)
		}
		s.Stage = "已撤銷授權"
		s.Note = "已阻止後續讀取。對方已收到的資料無法收回。"
		a.stopIfComplete()
		return nil
	}
	return errors.New("此授權已失效")
}
func (a *App) acknowledge(d *device, i int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if d.ctx.Err() != nil || d.ack[i] {
		return
	}
	s := &a.state
	d.ack[i] = true
	d.Verified++
	s.Done[i] = s.Sizes[i].Size
	s.Checked[i] = s.Done[i]
	s.Labels[i] = "接收端已驗證"
	s.Stage = "收到驗證回報"
	s.Note = d.IP + " 已回報 " + s.Sizes[i].Name + " SHA-256 相符"
	a.stopIfComplete()
}

// Delay shutdown to flush the final HTTP acknowledgement. Every membership
// change invalidates the timer, including a fresh share on the same address.
func (a *App) stopIfComplete() {
	s, g := &a.state, a.grants
	g.epoch++
	epoch := g.epoch
	if g.timer != nil {
		g.timer.Stop()
	}
	if len(s.Devices) == 0 || len(s.Sizes) == 0 {
		return
	}
	for _, d := range s.Devices {
		if d.Verified != len(s.Sizes) {
			return
		}
	}
	s.Stage = "接收端已全部驗證"
	s.Note = "所有授權都已回報完成，可停止分享。"
	if !s.AutoStop {
		return
	}
	s.Note = "所有接收端都已回報完成，即將停止分享。"
	g.timer = time.AfterFunc(time.Second, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.grants == g && epoch == g.epoch && g.ctx.Err() == nil && a.cancel != nil {
			a.state.AutoStopped = true
			a.cancel()
		}
	})
}
