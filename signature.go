//go:build sigstore

package main

import (
	"bytes"
	_ "embed"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// From sigstore/root-signing at 6ca0425e639f9ba5a87a1394368f8a9ee5e7ca7c.
//
//go:embed trusted_root.json
var rootJSON []byte

const publisher = "https://github.com/tsy9542/nagisend/.github/workflows/ci.yml@refs/heads/main"

func checkSignature(payload, raw []byte) error {
	return verifyIdentity(payload, raw, publisher)
}
func verifyIdentity(payload, raw []byte, subject string) error {
	trusted, err := root.NewTrustedRootFromJSON(rootJSON)
	if err != nil {
		return err
	}
	verifier, err := verify.NewVerifier(trusted, verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1), verify.WithSignedCertificateTimestamps(1))
	if err != nil {
		return err
	}
	id, err := verify.NewShortCertificateIdentity("https://token.actions.githubusercontent.com", "", subject, "")
	if err != nil {
		return err
	}
	var b bundle.Bundle
	if err = b.UnmarshalJSON(raw); err != nil {
		return err
	}
	_, err = verifier.Verify(&b, verify.NewPolicy(verify.WithArtifact(bytes.NewReader(payload)), verify.WithCertificateIdentity(id)))
	return err
}
