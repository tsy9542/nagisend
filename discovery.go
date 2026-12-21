package main

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Discovery is a hint only. No filenames, pairing secrets or hostnames on UDP.
const beacon = "NAGI/1 AVAILABLE"
const discoveryPort = 49277

// Send on the adapter chosen by the sender, including networks where
// limited broadcast follows another adapter's default route.
func broadcasts(ip string, addrs []net.Addr) []net.IP {
	out := []net.IP{net.IPv4bcast}
	for _, a := range addrs {
		subnet, ok := a.(*net.IPNet)
		if !ok || subnet.IP.String() != ip {
			continue
		}
		bits, width := subnet.Mask.Size()
		if width != 32 || bits < 1 || bits > 30 {
			continue
		}
		dst := append(net.IP(nil), subnet.IP.To4()...)
		for i := range dst {
			dst[i] |= ^subnet.Mask[i]
		}
		if dst.IsPrivate() {
			out = append(out, dst)
		}
		break
	}
	return out
}
func announce(ctx context.Context, ip string, n int) {
	msg := beacon
	if strconv.Itoa(n) != port {
		msg += " " + strconv.Itoa(n)
	}
	if !validIP(ip) {
		return
	}
	addrs, _ := net.InterfaceAddrs()
	targets := broadcasts(ip, addrs)
	conn, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
	if e != nil {
		return
	}
	defer conn.Close()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		for _, dst := range targets {
			_, _ = conn.WriteToUDP([]byte(msg), &net.UDPAddr{IP: dst, Port: discoveryPort})
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func nearby() ([]string, error) {
	list := []string{}
	conn, e := net.ListenUDP("udp4", &net.UDPAddr{Port: discoveryPort})
	if e != nil {
		return list, fmt.Errorf("無法搜尋附近裝置。請在接收端只開一個 Nagi，或手動輸入 IP。%w", e)
	}
	defer conn.Close()
	deadline := time.Now().Add(2300 * time.Millisecond)
	conn.SetReadDeadline(deadline)
	var buf [64]byte
	seen := map[string]bool{}
	for time.Now().Before(deadline) && len(list) < 32 {
		n, peer, e := conn.ReadFromUDP(buf[:])
		if e != nil {
			if ne, ok := e.(net.Error); !ok || !ne.Timeout() {
				return nil, e
			}
			break
		}
		ip := peer.IP.String()
		msg := string(buf[:n])
		if !validIP(ip) {
			continue
		}
		if msg != beacon {
			suffix, ok := strings.CutPrefix(msg, beacon+" ")
			if !ok {
				continue
			}
			_, p, err := endpoint(ip + ":" + suffix)
			if err != nil {
				continue
			}
			ip = net.JoinHostPort(ip, p)
		}
		if !seen[ip] {
			seen[ip] = true
			list = append(list, ip)
		}
	}
	sort.Strings(list)
	return list, nil
}
