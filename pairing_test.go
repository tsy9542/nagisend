package main

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBusyPort(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:"+port)
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	alt, err := listenShare("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer alt.Close()
	n := alt.Addr().(*net.TCPAddr).Port
	if strconv.Itoa(n) == port {
		t.Fatal("did not switch ports")
	}
	conn, e := net.DialTimeout("tcp4", alt.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	conn.Close()
}
func TestPairingFormat(t *testing.T) {
	code := token(20)
	for _, n := range []int{49276, 55555, 65535} {
		text := pairingText(code, n)
		parsed, p, err := parsePairing(strings.ToLower(text[:4] + " " + text[4:]))
		if err != nil || parsed != code || p != strconv.Itoa(n) {
			t.Fatal("incorrect pairing")
		}
	}
	for _, bad := range []string{code + "0000", code + "XYZQ", code + "0035", code + "FFFFF", ""} {
		if _, _, e := parsePairing(bad); e == nil {
			t.Fatal("invalid pairing accepted")
		}
	}
}
func TestHotspotBroadcast(t *testing.T) {
	ip := "172.20.10.4"
	a := &net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(28, 32)}
	list := broadcasts(ip, []net.Addr{a})
	if len(list) != 2 || list[1].String() != "172.20.10.15" {
		t.Fatal(list)
	}
	if len(broadcasts("192.168.1.8", []net.Addr{a})) != 1 {
		t.Fatal("wrong interface")
	}
}
