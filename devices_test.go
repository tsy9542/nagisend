package main

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestPerDeviceCompletion(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &App{cancel: cancel, grants: &grants{ctx: ctx}, state: State{Visual: true, AutoStop: true, Sizes: make([]item, 2), Done: make([]int64, 2), Checked: make([]int64, 2), Labels: make([]string, 2)}}
	x, y := a.grant("a", token(10)), a.grant("a", token(10))
	b, _ := json.Marshal(a.state)
	if bytes.Contains(b, []byte(x.key)) {
		t.Fatal("credential leak")
	}
	a.acknowledge(x, 0)
	a.acknowledge(x, 0)
	a.acknowledge(y, 1)
	if a.grants.timer != nil || x.Verified != 1 {
		t.Fatal("mixed ack")
	}
	a.acknowledge(y, 0)
	if a.grants.timer != nil {
		t.Fatal("unfinished peer")
	}
	if a.revoke(x.ID) != nil || x.ctx.Err() == nil || y.ctx.Err() != nil {
		t.Fatal("revoke scope")
	}
	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("did not stop")
	}
}
func TestRotateManual(t *testing.T) {
	g := &grants{ctx: context.Background(), manual: token(10), port: 49276}
	a := &App{grants: g}
	auth := "Bearer " + g.manual
	d := a.authorize(g, "one", auth)
	if d == nil || a.authorize(g, "two", auth) != nil {
		t.Fatal("binding")
	}
	if a.revoke(d.ID) != nil || a.authorize(g, "one", auth) != nil || a.authorize(g, "two", "Bearer "+g.manual) == nil {
		t.Fatal("rotation")
	}
}
