package main

import (
	"context"
	"net"
	"sort"
	"time"
)

// Discovery is a hint only. No filenames, pairing secrets or hostnames on UDP.
const beacon = "NAGI/1 AVAILABLE"
const discoveryPort = 49277

func announce(ctx context.Context, ip string) {
	if !validIP(ip) {
		return
	}
	conn, e := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)}, &net.UDPAddr{IP: net.IPv4bcast, Port: discoveryPort})
	if e != nil {
		return
	}
	defer conn.Close()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		_, _ = conn.Write([]byte(beacon))
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func nearby() []string {
	list := []string{}
	conn, e := net.ListenUDP("udp4", &net.UDPAddr{Port: discoveryPort})
	if e != nil {
		return list
	}
	defer conn.Close()
	deadline := time.Now().Add(2300 * time.Millisecond)
	conn.SetReadDeadline(deadline)
	var buf [64]byte
	seen := map[string]bool{}
	for time.Now().Before(deadline) && len(list) < 32 {
		n, peer, e := conn.ReadFromUDP(buf[:])
		if e != nil {
			break
		}
		ip := peer.IP.String()
		if string(buf[:n]) == beacon && validIP(ip) && !seen[ip] {
			seen[ip] = true
			list = append(list, ip)
		}
	}
	sort.Strings(list)
	return list
}
