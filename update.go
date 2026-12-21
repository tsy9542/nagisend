package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed VERSION
var buildVersion string
var version = strings.TrimSpace(buildVersion)

const (
	releaseAPI  = "https://api.github.com/repos/tsy9542/nagisend/releases/latest"
	releaseBase = "https://github.com/tsy9542/nagisend/releases/download/"
	packageName = "Nagi-Windows-x64.zip"
	maxPackage  = 32 << 20
)

var stableTag = regexp.MustCompile(`^v(0|[1-9][0-9]{0,6})\.(0|[1-9][0-9]{0,6})\.(0|[1-9][0-9]{0,6})$`)
var validDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func newer(tag, old string) bool {
	next, prev := stableTag.FindStringSubmatch(tag), stableTag.FindStringSubmatch(old)
	if next == nil || prev == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		a, _ := strconv.Atoi(next[i])
		b, _ := strconv.Atoi(prev[i])
		if a != b {
			return a > b
		}
	}
	return false
}

type releaseAsset struct {
	Name, State, Digest string
	Size                int64
	URL                 string `json:"browser_download_url"`
	Uploader            struct{ Login string }
}
type releaseInfo struct {
	Tag               string `json:"tag_name"`
	Prerelease, Draft bool
	Assets            []releaseAsset
}

func (r releaseInfo) packageAsset() (releaseAsset, error) {
	var selected releaseAsset
	if !stableTag.MatchString(r.Tag) || r.Prerelease || r.Draft {
		return selected, errors.New("非正式版本，已略過")
	}
	for _, v := range r.Assets {
		if v.Name != packageName {
			continue
		}
		if selected.Name != "" || v.State != "uploaded" || v.Uploader.Login != "github-actions[bot]" || v.URL != releaseBase+r.Tag+"/"+packageName || v.Size < 1 || v.Size > maxPackage || !validDigest.MatchString(v.Digest) {
			return releaseAsset{}, errors.New("發布來源或摘要不符，已停止更新")
		}
		selected = v
	}
	if selected.Name == "" {
		return selected, errors.New("發布尚未完成，請稍後重試")
	}
	return selected, nil
}
func allowedDownload(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil || u.Opaque != "" {
		return false
	}
	switch u.Host {
	case "release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com":
		return true
	case "github.com":
		return strings.HasPrefix(u.String(), releaseBase)
	}
	return false
}
func fetchRelease(ctx context.Context, source string, limit int64) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if e != nil || (source != releaseAPI && !allowedDownload(req.URL)) {
		return nil, errors.New("更新位址無效")
	}
	req.Header.Set("User-Agent", "Nagi/"+version)
	req.Header.Set("Accept-Encoding", "identity")
	client := http.Client{Timeout: 90 * time.Second, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if source == releaseAPI || len(via) > 3 || !allowedDownload(next.URL) {
			return errors.New("不允許的更新轉址")
		}
		return nil
	}}
	res, e := client.Do(req)
	if e != nil {
		return nil, errors.New("無法連線至 GitHub，區域網路傳輸仍可使用")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub 回應 %d，稍後可重新檢查", res.StatusCode)
	}
	if res.ContentLength > limit {
		return nil, errors.New("更新資料過大")
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, errors.New("更新資料不完整或超出限制")
	}
	return b, nil
}

// Never extract an archive path. Only the one regular root Nagi.exe is read.
func verifiedBinary(b []byte, asset releaseAsset, tag string) ([]byte, error) {
	if len(b) > maxPackage || int64(len(b)) != asset.Size || fmt.Sprintf("sha256:%x", sha256.Sum256(b)) != asset.Digest {
		return nil, errors.New("更新包大小或 SHA-256 不符")
	}
	z, e := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if e != nil || len(z.File) > 64 {
		return nil, errors.New("無效更新包")
	}
	var exe *zip.File
	var foundVersion bool
	for _, f := range z.File {
		if f.Name == "VERSION" {
			if foundVersion || !f.Mode().IsRegular() || f.UncompressedSize64 > 64 {
				return nil, errors.New("版本檔異常")
			}
			v, err := f.Open()
			if err != nil {
				return nil, err
			}
			value, err := io.ReadAll(io.LimitReader(v, 65))
			v.Close()
			if err != nil || strings.TrimSpace(string(value)) != tag {
				return nil, errors.New("更新包版本不符")
			}
			foundVersion = true
		}
		if f.Name != "Nagi.exe" {
			continue
		}
		if exe != nil || !f.Mode().IsRegular() || f.UncompressedSize64 > maxPackage {
			return nil, errors.New("執行檔項目不符")
		}
		exe = f
	}
	if !foundVersion {
		return nil, errors.New("更新包缺少版本檔")
	}
	if exe == nil {
		return nil, errors.New("更新包缺少 Nagi.exe")
	}
	in, e := exe.Open()
	if e != nil {
		return nil, e
	}
	defer in.Close()
	data, e := io.ReadAll(io.LimitReader(in, maxPackage+1))
	if e != nil || len(data) > maxPackage || len(data) < 64 || string(data[:2]) != "MZ" {
		return nil, errors.New("執行檔格式錯誤")
	}
	off := uint64(binary.LittleEndian.Uint32(data[60:64]))
	if off+6 > uint64(len(data)) || string(data[off:off+6]) != "PE\x00\x00\x64\x86" {
		return nil, errors.New("僅支援 Windows x64")
	}
	return data, nil
}
func stageFile(dir, pattern string, b []byte) (string, error) {
	f, e := os.CreateTemp(dir, pattern)
	if e != nil {
		return "", e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		os.Remove(f.Name())
		return "", e
	}
	return f.Name(), nil
}

// MoveFile on Windows and link/unlink on Linux never overwrite another entry.
func swapBinary(target string, data []byte, move func(string, string) error) (string, error) {
	dir := filepath.Dir(target)
	if e := safeDir(dir, false); e != nil {
		return "", e
	}
	st, e := os.Lstat(target)
	if e != nil || linked(st) || !st.Mode().IsRegular() {
		return "", errors.New("請從本機一般資料夾執行 Nagi.exe")
	}
	tmp, e := stageFile(dir, ".nagi-update-*", data)
	if e != nil {
		return "", e
	}
	defer os.Remove(tmp)
	check, e := os.ReadFile(tmp)
	if e != nil || !bytes.Equal(check, data) {
		return "", errors.New("寫入後驗證失敗")
	}
	backup := target + "." + version + "-" + token(5) + ".bak"
	if e = move(target, backup); e != nil {
		return "", fmt.Errorf("無法保留舊版，請確認程式目錄可寫入：%w", e)
	}
	if e = move(tmp, target); e != nil {
		if re := move(backup, target); re != nil {
			return backup, fmt.Errorf("安裝失敗，請保留並還原備份 %s：%w", backup, re)
		}
		return "", errors.New("安裝失敗，已還原舊版")
	}
	return backup, nil
}

type updateView struct {
	Version, Mode, Message, Latest, Backup string
	Working, Installed, Supported          bool
}

func manifestText(tag string, a releaseAsset) string {
	return fmt.Sprintf("nagi/windows-amd64\n%s\n%s\n%d\n%s\n", tag, packageName, a.Size, a.Digest)
}

type updater struct {
	verify   func([]byte, []byte) error
	mu       sync.Mutex
	view     updateView
	asset    releaseAsset
	original os.FileInfo
	path     string
}

func updatePref() string {
	dir, e := os.UserConfigDir()
	if e != nil {
		return ""
	}
	return filepath.Join(dir, "NagiSend", "updates.txt")
}
func newUpdater() *updater {
	u := &updater{view: updateView{Version: version, Mode: "notify", Message: "尚未檢查"}}
	u.path, _ = os.Executable()
	u.original, _ = os.Lstat(u.path)
	u.view.Supported = runtime.GOOS == "windows" && runtime.GOARCH == "amd64" && u.original != nil && strings.EqualFold(filepath.Base(u.path), "Nagi.exe")
	if b, e := os.ReadFile(updatePref()); e == nil && (string(b) == "auto" || string(b) == "manual") {
		u.view.Mode = string(b)
	}
	if !u.view.Supported {
		u.view.Message = "自動安裝適用於 Windows x64 的 Nagi.exe"
	}
	return u
}
func (u *updater) snapshot() updateView { u.mu.Lock(); defer u.mu.Unlock(); return u.view }
func (u *updater) preference(mode string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.view.Working {
		return errors.New("更新作業中，請稍後再變更")
	}
	if mode != "auto" && mode != "manual" && mode != "notify" {
		return errors.New("更新選項不符")
	}
	path := updatePref()
	if path == "" {
		return errors.New("設定資料夾不可用")
	}
	dir := filepath.Dir(path)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	tmp, e := stageFile(dir, "update-pref-*", []byte(mode))
	if e != nil {
		return e
	}
	defer os.Remove(tmp)
	if e = os.Rename(tmp, path); e != nil {
		return e
	}
	u.view.Mode = mode
	return nil
}
func (u *updater) begin(a *App, action, expected string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.view.Working || u.view.Installed {
		return errors.New("更新進行中或已安裝")
	}
	if !u.view.Supported {
		return errors.New(u.view.Message)
	}
	if action == "install" && (u.view.Latest == "" || expected != u.view.Latest) {
		return errors.New("請重新檢查版本")
	}
	u.view.Working = true
	u.view.Message = "正在檢查 GitHub 正式版…"
	go func() {
		err := u.work(a, action, expected)
		u.mu.Lock()
		defer u.mu.Unlock()
		u.view.Working = false
		if err != nil {
			u.view.Message = err.Error()
		}
	}()
	return nil
}
func (u *updater) work(a *App, action, expected string) error {
	return u.perform(a, action, expected, fetchRelease)
}
func (u *updater) perform(a *App, action, expected string, fetch func(context.Context, string, int64) ([]byte, error)) error {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	b, e := fetch(ctx, releaseAPI, 1<<20)
	if e != nil {
		return e
	}
	var latest releaseInfo
	if json.Unmarshal(b, &latest) != nil || !stableTag.MatchString(latest.Tag) || latest.Draft || latest.Prerelease {
		return errors.New("無法確認正式版本")
	}
	if !newer(latest.Tag, version) {
		u.mu.Lock()
		u.view.Latest = ""
		u.view.Message = "已是最新版"
		u.mu.Unlock()
		return nil
	}
	asset, e := latest.packageAsset()
	if e != nil {
		return e
	}
	u.mu.Lock()
	changed := expected != latest.Tag || asset.Digest != u.asset.Digest
	u.asset = asset
	u.view.Latest = latest.Tag
	install := action == "install" && !changed || action == "startup" && u.view.Mode == "auto"
	if !install {
		u.view.Message = "發現 " + latest.Tag + "，可在閒置時更新"
		u.mu.Unlock()
		return nil
	}
	u.view.Message = "下載並驗證 " + latest.Tag + "…"
	u.mu.Unlock()
	base := releaseBase + latest.Tag + "/"
	msg, e := fetch(ctx, base+"manifest.txt", 1024)
	if e != nil {
		return e
	}
	if string(msg) != manifestText(latest.Tag, asset) {
		return errors.New("更新清單不符，已取消安裝")
	}
	proof, e := fetch(ctx, base+"manifest.sigstore.json", 512<<10)
	if e != nil {
		return e
	}
	verify := u.verify
	if verify == nil {
		verify = checkSignature
	}
	if e = verify(msg, proof); e != nil {
		return fmt.Errorf("發布簽章驗證失敗，已取消安裝：%w", e)
	}
	b, e = fetch(ctx, asset.URL, asset.Size)
	if e != nil {
		return e
	}
	data, e := verifiedBinary(b, asset, latest.Tag)
	if e != nil {
		return e
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state.Busy || a.choosing || a.state.Stage == "請確認清單" || a.quitting {
		return errors.New("已保留目前工作，請在閒置時更新")
	}
	current, e := os.Lstat(u.path)
	if e != nil || !os.SameFile(current, u.original) {
		return errors.New("程式已被其他視窗更新，請重新開啟")
	}
	backup, e := swapBinary(u.path, data, publish)
	if e != nil {
		return e
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.view.Backup = backup
	u.view.Installed = true
	u.view.Message = "已安裝 " + latest.Tag + "，下次開啟生效。"
	return nil
}
