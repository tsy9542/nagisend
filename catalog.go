package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

const limit = 8 << 20
const record = ".nagisend.json"

func validate(list []item) error {
	if len(list) == 0 || len(list) > 10000 {
		return errors.New("請選擇包含 1 至 10,000 個檔案的來源")
	}
	seen := map[string]bool{}

	for _, f := range list {
		if strings.Count(f.Name, "/") > 64 || !utf8.ValidString(f.Name) || !fs.ValidPath(f.Name) || len(f.Name) > 2048 || strings.ContainsAny(f.Name, "\\:*?\"<>|~") || strings.Contains(strings.ToLower(f.Name), ".nagisend") {
			return fmt.Errorf("不支援的路徑 %q", f.Name)
		}
		if _, e := filepath.Localize(f.Name); e != nil {
			return e
		}
		prefix := ""
		parts := strings.Split(strings.ToUpper(f.Name), "/")
		for j, s := range parts {
			stem, _, _ := strings.Cut(s, ".")
			stem = strings.TrimSpace(stem)
			if strings.TrimRight(s, ". ") != s || strings.Contains("|CON|NUL|AUX|PRN|CONIN$|CONOUT$|", "|"+stem+"|") || ((strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && len([]rune(stem)) == 4 && strings.ContainsAny(stem, "0123456789¹²³")) {
				return fmt.Errorf("無效檔名 %q", s)
			}
			for _, r := range s {
				if r < 32 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
					return errors.New("檔名含控制字元")
				}
			}
			prefix += "/" + s
			last := j == len(parts)-1
			if file, ok := seen[prefix]; ok && (file || last) {
				return errors.New("路徑衝突")
			}
			seen[prefix] = last
		}
		if b, e := hex.DecodeString(f.Hash); e != nil || len(b) != 32 || f.Size < 0 || f.Size > 500<<30 {
			return errors.New("清單格式錯誤或單檔超過 500 GiB")
		}

	}
	return nil
}
func (a *App) load(list []item) {
	a.update(func(s *State) {
		s.Sizes = list
		s.Done = make([]int64, len(list))
		s.Checked = make([]int64, len(list))
		s.Labels = make([]string, len(list))
	})
}
// sharedSourceDir preserves the previous layout for a single selection or
// siblings and keeps relative paths intact when sources span multiple folders.
func sharedSourceDir(paths []string) (string, error) {
	if len(paths) == 0 {
		return "", errors.New("請加入至少一個來源")
	}
	dir := filepath.Dir(paths[0])
	for _, path := range paths {
		if filepath.Dir(path) == path {
			return "", errors.New("請選擇檔案或子資料夾")
		}
		if !strings.EqualFold(filepath.VolumeName(dir), filepath.VolumeName(path)) {
			return "", errors.New("不同磁碟的來源請分批傳送")
		}
		parent := filepath.Dir(path)
		for {
			rel, err := filepath.Rel(dir, parent)
			if err != nil {
				return "", fmt.Errorf("無法取得共用上層目錄：%w", err)
			}
			if rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				break
			}
			next := filepath.Dir(dir)
			if next == dir {
				return "", errors.New("來源沒有共用的上層目錄")
			}
			dir = next
		}
	}
	return dir, nil
}

func (a *App) scan(ctx context.Context, src string) (string, []item, error) {
	paths := strings.Split(src, "\n")
	sort.Strings(paths)
	dir, err := sharedSourceDir(paths)
	if err != nil {
		return "", nil, err
	}
	var list []item
	a.say("掃描中", "正在列出檔案，包含隱藏檔案。")
	for _, src = range paths {
		// Walk only explicitly selected sources, never the common ancestor.
		// Check the intervening directories too, since a selected file can
		// otherwise sit below a link or Windows reparse point.
		if err = safeDir(filepath.Dir(src), false); err != nil {
			return "", nil, fmt.Errorf("來源資料夾無法安全讀取：%w", err)
		}
		err = filepath.WalkDir(src, func(path string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			st, e := d.Info()
			if e != nil {
				return e
			}
			if linked(st) {
				return fmt.Errorf("請移除連結或重新解析點 %s", path)
			}
			if d.IsDir() {
				return nil
			}
			if !st.Mode().IsRegular() || len(list) >= 10000 {
				return errors.New("包含特殊檔案或超過一萬個檔案")
			}
			name, e := filepath.Rel(dir, path)
			if e != nil {
				return e
			}
			list = append(list, item{filepath.ToSlash(name), st.Size(), strings.Repeat("0", 64)})
			return nil
		})
		if err != nil {
			return "", nil, err
		}
	}
	if err = validate(list); err != nil {
		return "", nil, err
	}
	a.load(append([]item(nil), list...))
	buf := make([]byte, 2<<20)
	root, e := os.OpenRoot(dir)
	if e != nil {
		return "", nil, e
	}
	defer root.Close()
	for i, f := range list {
		a.say("計算來源摘要", f.Name+"　讀取完成後顯示配對碼。")
		fp, e := root.Open(filepath.FromSlash(f.Name))
		if e != nil {
			return "", nil, e
		}
		before, err := fp.Stat()
		if err != nil || !before.Mode().IsRegular() || before.Size() != f.Size {
			fp.Close()
			return "", nil, errors.New("來源檔案已改變，請重新分享")
		}
		h := sha256.New()
		var n int64
		for n < f.Size {
			if ctx.Err() != nil {
				fp.Close()
				return "", nil, ctx.Err()
			}
			k, e := io.ReadFull(fp, buf[:min(int64(len(buf)), f.Size-n)])
			if e != nil {
				fp.Close()
				return "", nil, e
			}
			h.Write(buf[:k])
			n += int64(k)
			a.progress(i, n, "計算中")
		}
		after, err := fp.Stat()
		fp.Close()
		current, ce := inspect(filepath.Join(dir, f.Name), f)
		if err != nil || ce != nil || !os.SameFile(before, current) || !before.ModTime().Equal(after.ModTime()) || !before.ModTime().Equal(current.ModTime()) {
			return "", nil, errors.New("來源在讀取時改變，請先停止寫入並重新分享")
		}
		list[i].Hash = hex.EncodeToString(h.Sum(nil))
		a.progress(i, n, "已建立摘要")
	}
	a.load(list)
	return dir, list, nil
}
func parse(r io.Reader) ([]item, string, error) {
	b, e := io.ReadAll(io.LimitReader(r, limit+1))
	if e != nil || len(b) > limit {
		return nil, "", errors.New("清單讀取失敗或超過 8 MiB")
	}
	var list []item
	if e = json.Unmarshal(b, &list); e != nil {
		return nil, "", e
	}
	if e = validate(list); e != nil {
		return nil, "", e
	}
	return list, fmt.Sprintf("%x", sha256.Sum256(b)), nil
}
func (p peer) catalog(ctx context.Context) ([]item, string, error) {
	if e := p.hello(ctx); e != nil {
		return nil, "", e
	}
	r, e := p.get(ctx, "/manifest")
	if e != nil {
		return nil, "", e
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, "", wrong
	}
	return parse(r.Body)
}
func safeDir(dir string, create bool) error {
	st, e := os.Lstat(dir)
	if os.IsNotExist(e) && create {
		if filepath.Dir(dir) == dir {
			return e
		}
		if e = safeDir(filepath.Dir(dir), true); e != nil {
			return e
		}
		return os.Mkdir(dir, 0700)
	}
	if e != nil {
		return e
	}
	if linked(st) || !st.IsDir() {
		return errors.New("目的地含連結或非目錄")
	}
	if filepath.Dir(dir) != dir {
		return safeDir(filepath.Dir(dir), false)
	}
	return nil
}
func (a *App) runReceive(ctx context.Context, p peer, dir, mode, expected string, direct bool) error {
	var list []item
	var id string
	var e error
	if mode == "verify" {
		if err := safeDir(dir, false); err != nil {
			return err
		}
		st, se := os.Lstat(filepath.Join(dir, record))
		if se != nil || linked(st) || !st.Mode().IsRegular() {
			return errors.New("請選擇有原始清單的收件目錄")
		}
		fp, err := os.Open(filepath.Join(dir, record))
		if err != nil {
			return errors.New("請選取含 .nagisend.json 的 Nagi 收件目錄")
		}
		defer fp.Close()
		list, id, e = parse(fp)
	} else {
		list, id, e = p.catalog(ctx)
	}
	if e != nil {
		return e
	}
	a.load(list)
	if mode == "test" {
		a.update(func(s *State) { s.ID = id })
		a.say("請確認清單", "確認所有檔名、容量與來源可信後，再按接收或續傳。")
		return nil
	}
	if mode == "receive" {
		if id != expected {
			return errors.New("請重新預覽檔案清單")
		}
		base := dir
		if a.state.Legacy {
			if e = safeDir(base, false); e != nil {
				return e
			}
			unlock, err := lockNamed(base, ".pmbridge.lock")
			if err != nil {
				return errors.New("請先關閉舊版傳輸工具，確認目錄可寫入")
			}
			defer unlock()
		}
		dir, e = receiveDestination(base, id, list, direct, a.state.Legacy)
		if e != nil {
			return e
		}
		if dir != a.state.Destination {
			return errors.New("目的地已變更，請再次預覽")
		}
		if e = safeDir(dir, true); e != nil {
			return e
		}
		if e = storeManifest(dir, list); e != nil {
			return e
		}
		if !direct {
			lastFolder(base)
		}
		a.update(func(s *State) { s.Path = dir })
	}
	return a.receive(ctx, p, dir, mode == "receive")
}
