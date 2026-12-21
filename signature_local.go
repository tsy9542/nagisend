//go:build !sigstore

package main

import "errors"

func checkSignature(payload, raw []byte) error {
	return errors.New("本機開發版未包含驗簽模組，已停用安裝")
}
