//go:build sigstore

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
)

func TestReleaseProof(t *testing.T) {
	if os.Getenv("NAGI_CHECK_RELEASE") != "1" {
		t.Skip("release job only")
	}
	read := func(name string) []byte {
		b, e := os.ReadFile(name)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	pkg := read(packageName)
	msg, sig := read("manifest.txt"), read("manifest.sigstore.json")
	a := releaseAsset{Size: int64(len(pkg)), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(pkg))}
	if len(sig) > 512<<10 || string(msg) != manifestText(version, a) {
		t.Fatal("release mismatch")
	}
	if err := checkSignature(msg, sig); err != nil {
		t.Fatal(err)
	}
	if verifyIdentity(msg, sig, publisher+"-wrong") == nil || checkSignature(append(msg, '!'), sig) == nil || checkSignature(msg, sig[:len(sig)/2]) == nil {
		t.Fatal("signature failure accepted")
	}
	if _, e := verifiedBinary(pkg, a, version); e != nil {
		t.Fatal(e)
	}
}
