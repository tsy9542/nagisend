package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func fixture(t *testing.T, entries ...string) (releaseInfo, []byte) {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	data := make([]byte, 128)
	copy(data, "MZ")
	data[60] = 64
	copy(data[64:], "PE\x00\x00\x64\x86")
	for _, name := range entries {
		f, e := z.Create(name)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write(data); e != nil {
			t.Fatal(e)
		}
	}
	vf, ve := z.Create("VERSION")
	if ve != nil {
		t.Fatal(ve)
	}
	fmt.Fprintln(vf, "v999.0.0")
	if e := z.Close(); e != nil {
		t.Fatal(e)
	}
	tag := "v999.0.0"
	asset := releaseAsset{Name: packageName, Size: int64(b.Len()), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(b.Bytes())), URL: releaseBase + tag + "/" + packageName, State: "uploaded"}
	asset.Uploader.Login = "github-actions[bot]"
	return releaseInfo{Tag: tag, Assets: []releaseAsset{asset}}, b.Bytes()
}
func TestUpdatePolicy(t *testing.T) {
	if !newer("v1.10.0", "v1.9.2") || !newer("v2.0.0", "v1.99.99") {
		t.Fatal("ordering")
	}
	for _, v := range []string{"v1.2.3", "v1.0.0", "v1.02.4", "v2.1.0-beta", "heads/main", "v9.0.1/xx", "v9.0.0\n"} {
		if newer(v, "v1.2.3") {
			t.Fatal(v)
		}
	}
	for _, raw := range []string{"http://github.com/", "https://github.com.attacker.test/", "https://github.com:8000/", "https://user@objects.githubusercontent.com/", "file:///tmp/a", "https://github.com/another/repo"} {
		u, _ := url.Parse(raw)
		if allowedDownload(u) {
			t.Fatal(raw)
		}
	}
	for _, change := range []func(*releaseInfo){
		func(r *releaseInfo) { r.Draft = true }, func(r *releaseInfo) { r.Prerelease = true },
		func(r *releaseInfo) { r.Assets[0].URL = "https://example.org/a" },
		func(r *releaseInfo) { r.Assets[0].Digest = "" }, func(r *releaseInfo) { r.Assets[0].Size = maxPackage + 1 },
		func(r *releaseInfo) { r.Assets[0].Uploader.Login = "other" },
		func(r *releaseInfo) { r.Assets = append(r.Assets, r.Assets[0]) },
	} {
		r, _ := fixture(t, "Nagi.exe")
		change(&r)
		if _, e := r.packageAsset(); e == nil {
			t.Fatal("invalid metadata accepted")
		}
	}
}
func TestUpdateArchive(t *testing.T) {
	r, b := fixture(t, "Nagi.exe", "LICENSE")
	asset, e := r.packageAsset()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = verifiedBinary(b, asset, r.Tag); e != nil {
		t.Fatal(e)
	}
	if _, e = verifiedBinary(b, asset, "v998.0.0"); e == nil {
		t.Fatal("mismatched embedded version")
	}
	b[0] ^= 1
	if _, e = verifiedBinary(b, asset, r.Tag); e == nil {
		t.Fatal("mutated archive")
	}
	for _, names := range [][]string{{"../Nagi.exe"}, {"Nagi.exe", "Nagi.exe"}, {"other.exe"}} {
		r, b = fixture(t, names...)
		if _, e = verifiedBinary(b, r.Assets[0], r.Tag); e == nil {
			t.Fatal("unexpected entry")
		}
	}
}
func TestInstallFlow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Nagi.exe")
	if e := os.WriteFile(path, []byte("old"), 0600); e != nil {
		t.Fatal(e)
	}
	st, _ := os.Lstat(path)
	r, b := fixture(t, "Nagi.exe")
	meta, _ := json.Marshal(r)
	fetch := func(ctx context.Context, source string, limit int64) ([]byte, error) {
		if source == releaseAPI {
			return meta, nil
		}
		if source == releaseBase+r.Tag+"/manifest.txt" {
			return []byte(manifestText(r.Tag, r.Assets[0])), nil
		}
		if source == releaseBase+r.Tag+"/manifest.sigstore.json" {
			return []byte("fixture"), nil
		}
		if source == r.Assets[0].URL {
			return b, nil
		}
		t.Fatal("unexpected host")
		return nil, nil
	}
	a := &App{}
	u := &updater{path: path, original: st, view: updateView{Mode: "notify"}}
	if e := u.perform(a, "startup", "", fetch); e != nil || u.view.Installed || u.view.Latest != r.Tag {
		t.Fatal("notice", e)
	}
	if e := u.perform(a, "install", r.Tag, fetch); e == nil || u.view.Installed {
		t.Fatal("invalid signature installed")
	}
	u.verify = func(b, s []byte) error {
		if string(s) != "fixture" {
			t.Fatal("missing proof")
		}
		return nil
	}
	a.state.Busy = true
	if e := u.perform(a, "install", r.Tag, fetch); e == nil || u.view.Installed {
		t.Fatal("busy")
	}
	a.state.Busy = false
	u.view.Mode = "auto"
	if e := u.perform(a, "startup", "", fetch); e != nil || !u.view.Installed {
		t.Fatal("auto", e)
	}
	old, _ := os.ReadFile(u.view.Backup)
	data, _ := os.ReadFile(path)
	if string(old) != "old" || len(data) != 128 {
		t.Fatal("bad swap")
	}
}
func TestRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Nagi.exe")
	os.WriteFile(path, []byte("old"), 0600)
	calls := 0
	_, e := swapBinary(path, []byte("new"), func(a, b string) error {
		calls++
		if calls == 2 {
			return errors.New("interrupted install")
		}
		return publish(a, b)
	})
	data, _ := os.ReadFile(path)
	if e == nil || string(data) != "old" || calls != 3 {
		t.Fatal("rollback failed")
	}
}

// Run a private copy of this test binary from a temporary directory so
// Windows also exercises renaming the running image, not just inert files.
func TestWindowsLiveSwap(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows")
	}
	path, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	if copied := os.Getenv("NAGI_TEST_COPY"); copied != "" {
		if !strings.EqualFold(copied, path) || !strings.EqualFold(filepath.Base(path), "Nagi.exe") {
			t.Fatal("wrong child path")
		}
		payload, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = swapBinary(path, payload, publish); e != nil {
			t.Fatal(e)
		}
		return
	}
	payload, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	dest := filepath.Join(t.TempDir(), "Nagi.exe")
	if e = os.WriteFile(dest, payload, 0700); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(dest, "-test.run=^TestWindowsLiveSwap$")
	cmd.Env = append(os.Environ(), "NAGI_TEST_COPY="+dest)
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(e, string(b))
	}
}
