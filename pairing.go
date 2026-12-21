package main

import (
	"encoding/base32"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Keep the complete original credential. Only fallback listeners append a
// ninth group, containing the public TCP port in four hexadecimal digits.
func listenShare(ip string) (net.Listener, error) {
	ln, first := net.Listen("tcp4", net.JoinHostPort(ip, port))
	if first == nil {
		return ln, nil
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		return nil, fmt.Errorf("無法啟動分享，請重新偵測 Wi-Fi IP。預設連接埠：%v。備用連接埠：%w", first, err)
	}
	return ln, nil
}

func pairingText(code string, n int) string {
	if strconv.Itoa(n) == port {
		return code
	}
	return fmt.Sprintf("%s%04X", code, n)
}

func parsePairing(raw string) (string, string, error) {
	invalid := errors.New("請輸入完整配對碼（8 或 9 組，每組 4 碼），並確認兩台都已更新")
	code := strings.ToUpper(strings.Join(strings.Fields(strings.ReplaceAll(raw, "-", "")), ""))
	target := port
	if len(code) == 36 {
		n, e := strconv.ParseUint(code[32:], 16, 16)
		if e != nil || n < 1024 {
			return "", "", invalid
		}
		target = strconv.Itoa(int(n))
		code = code[:32]
	}
	if len(code) != 32 || strings.Contains(code, "=") {
		return "", "", invalid
	}
	if _, e := base32.StdEncoding.DecodeString(code); e != nil {
		return "", "", invalid
	}
	return code, target, nil
}
