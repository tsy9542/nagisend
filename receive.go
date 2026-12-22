package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

func (a *App) verify(ctx context.Context, i int, path string) error {
	f := a.state.Sizes[i]
	st, e := inspect(path, f)
	if e != nil {
		return e
	}
	a.say("完整驗證", f.Name+"　正在從接收端硬碟讀回，逐位元組計算 SHA-256。")
	a.progress(i, f.Size, "驗證中")
	h := sha256.New()
	in, e := os.Open(path)
	if e != nil {
		return e
	}
	defer in.Close()
	buf := make([]byte, min(f.Size, 4<<20))
	var n int64
	for n < f.Size {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		k, err := io.ReadFull(in, buf[:min(int64(len(buf)), f.Size-n)])
		if err != nil {
			return err
		}
		h.Write(buf[:k])
		n += int64(k)
		a.check(i, n)
	}
	now, err := inspect(path, f)
	if err != nil || !os.SameFile(st, now) || !st.ModTime().Equal(now.ModTime()) || fmt.Sprintf("%x", h.Sum(nil)) != f.Hash {
		a.progress(i, f.Size, "驗證未通過")
		return fmt.Errorf("%s 驗證不符，檔案已保留。請核對來源。若是既有正式檔，請先移至其他位置再重試", path)
	}
	return nil
}
func (a *App) block(ctx context.Context, p peer, i int, off int64, buf []byte) error {
	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt > 0 {
			a.progress(i, off, "等待重連")
			a.say("自動重連", fmt.Sprintf("第 %d 次重試，5 秒後重新連線。若傳送端已重開或 IP 改變，請暫停並更新配對資料。", attempt))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Second):
			}
		}
		r, err := p.get(ctx, fmt.Sprintf("/block?i=%d&offset=%d", i, off))
		if errors.Is(err, wrong) {
			return wrong
		}
		if err != nil {
			continue
		}
		if r.StatusCode != 200 {
			r.Body.Close()
			switch r.StatusCode {
			case 403:
				return wrong
			case 503:
				continue
			default:
				return fmt.Errorf("來源檔案已變更或無法讀取（%d）。請檢查傳送端並重開分享", r.StatusCode)
			}
		}
		if r.ContentLength != int64(len(buf)) {
			r.Body.Close()
			return errors.New("接收長度不符")
		}
		a.say("接收中", a.state.Sizes[i].Name+"　每 16 MiB 保存一次，斷線自動重試。")
		n := 0
		for n < len(buf) {
			k, e := r.Body.Read(buf[n:])
			n += k
			a.progress(i, off+int64(n), "接收中")
			if e != nil {
				break
			}
		}
		r.Body.Close()
		if n != len(buf) {
			continue
		}
		if fmt.Sprintf("%x", sha256.Sum256(buf)) == r.Header.Get("X-SHA256") {
			return nil
		}
		if attempt >= 3 {
			return errors.New("區塊驗證多次失敗，請檢查硬碟及連線")
		}
	}
}
func (a *App) transfer(ctx context.Context, p peer, i int, path string, buf []byte) error {
	f := a.state.Sizes[i]
	tmp := path + ".nagisend.part"
	journal := tmp + ".sha256"
	header := []byte("NS1 " + f.Hash + "\n")
	_, err := os.Lstat(tmp)
	fresh := os.IsNotExist(err)
	if !fresh && err != nil {
		return err
	}
	var hashes []byte
	if fresh {
		if st, e := os.Lstat(journal); e == nil {
			if linked(st) || !st.Mode().IsRegular() || st.Size() != int64(len(header)) {
				return errors.New("發現其他紀錄檔，請先備份並移走 " + journal)
			}
			if data, err := os.ReadFile(journal); err != nil || string(data) != string(header) {
				return errors.New("紀錄檔不符，請先備份並移走 " + journal)
			}
			if err := os.Remove(journal); err != nil {
				return err
			}
		}
		fh, e := os.OpenFile(journal, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = fh.Write(header)
		if e == nil {
			e = fh.Sync()
		}
		fh.Close()
		if e != nil {
			return e
		}
	} else {
		st, e := os.Lstat(tmp)
		if e != nil || linked(st) || !st.Mode().IsRegular() || st.Size() > f.Size {
			return errors.New("暫存檔異常，請將暫存檔及紀錄移至備份資料夾再試")
		}
		st, e = os.Lstat(journal)
		if e != nil || linked(st) || !st.Mode().IsRegular() || st.Size() > 1<<20 {
			return errors.New("缺少有效續傳紀錄。請將 .nagisend.part 及同名 .sha256 檔移至備份資料夾")
		}
		data, e := os.ReadFile(journal)
		if e != nil || len(data) < len(header) || string(data[:len(header)]) != string(header) {
			return errors.New("暫存紀錄與版本不符，請改用空白資料夾")
		}
		hashes = data[len(header):]
	}
	flags := os.O_RDWR
	if fresh {
		flags |= os.O_CREATE | os.O_EXCL
	}
	out, err := os.OpenFile(tmp, flags, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	j, err := os.OpenFile(journal, os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer j.Close()
	if err = checkPartial(out); err != nil {
		return err
	}
	if err = checkPartial(j); err != nil {
		return err
	}
	var off int64
	pos := int64(len(header))
	a.say("檢查續傳點", "正在讀回 "+f.Name+" 既有區塊。")
	for len(hashes) >= 32 && off < f.Size {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		block := buf[:min(int64(len(buf)), f.Size-off)]
		_, e := out.ReadAt(block, off)
		if e != nil && e != io.EOF {
			return e
		}
		if e != nil || sha256.Sum256(block) != [32]byte(hashes[:32]) {
			break
		}
		off += int64(len(block))
		pos += 32
		hashes = hashes[32:]
		a.progress(i, off, "續傳檢查")
	}
	// A partial write or invalid suffix is never counted as committed.
	if err = j.Truncate(pos); err != nil {
		return err
	}
	if err = out.Truncate(off); err != nil {
		return err
	}
	var source *legacyReader
	if a.state.Legacy && off < f.Size {
		source, err = openLegacy(filepath.Dir(filepath.Dir(path)), a.state.Sizes)
		if err != nil {
			return err
		}
		defer source.file.Close()
		a.say("匯入舊版進度", "逐塊核對並複製到 Nagi 批次。原檔不變。")
	}
	for off < f.Size {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		block := buf[:min(int64(len(buf)), f.Size-off)]
		if source != nil {
			ok, readErr := source.read(block, off)
			if readErr != nil {
				return readErr
			}
			if !ok {
				if off == 0 {
					return errors.New("第一個舊版區塊驗證失敗，已停止以免整檔重傳")
				}
				source = nil
			}
		}
		if source == nil {
			if err = a.block(ctx, p, i, off, block); err != nil {
				return err
			}
		}
		if err = a.space(filepath.Dir(path), int64(len(block))); err != nil {
			return err
		}
		digest := sha256.Sum256(block)
		if _, err = out.WriteAt(block, off); err != nil {
			return err
		}
		if err = out.Sync(); err != nil {
			return err
		}
		if _, err = j.WriteAt(digest[:], pos); err != nil {
			return err
		}
		if err = j.Sync(); err != nil {
			return err
		}
		pos += 32
		off += int64(len(block))
		if source != nil {
			a.progress(i, off, "已從舊版匯入")
		}
	}
	if err = out.Close(); err != nil {
		return err
	}
	j.Close()
	if err = a.verify(ctx, i, tmp); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err = publish(tmp, path); err != nil {
		return err
	}
	os.Remove(journal)
	return nil
}
func (a *App) space(dir string, need int64) error {
	free, e := available(dir)
	if e != nil {
		return e
	}
	a.update(func(s *State) { s.Free = free })
	if free < need+reserve {
		return fmt.Errorf("空間不足，需可用 %.2f GiB（包含預留 64 MiB），目前 %.2f GiB。可釋出空間後續傳", float64(need+reserve)/(1<<30), float64(free)/(1<<30))
	}
	return nil
}
func (a *App) receive(ctx context.Context, p peer, dir string, online bool) error {
	files := a.state.Sizes
	if e := safeDir(dir, false); e != nil {
		return e
	}
	release, e := lock(dir)
	if e != nil {
		return fmt.Errorf("無法鎖定結果目錄，請確認路徑、寫入權限或是否已經在傳輸：%w", e)
	}
	defer release()
	var need int64
	for i, f := range files {
		path := filepath.Join(dir, f.Name)
		if e := safeDir(filepath.Dir(path), online); e != nil {
			return e
		}
		if _, e := inspect(path, f); e == nil {
			a.progress(i, f.Size, "待驗證")
		} else if !os.IsNotExist(e) || !online {
			return e
		} else {
			need += f.Size
			if s, e := os.Lstat(path + ".nagisend.part"); e == nil && s.Mode().IsRegular() && s.Size() <= f.Size {
				need -= s.Size()
			}
		}
	}
	if need > 0 {
		if e := a.space(dir, need); e != nil {
			return e
		}
	}
	// Independent files have separate journals. Never process one file in two workers.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var group sync.WaitGroup
	var once sync.Once
	var first error
	jobs := make(chan int, len(files))
	for i := range files {
		jobs <- i
	}
	close(jobs)
	for range min(3, len(files)) {
		group.Add(1)
		go func() {
			defer group.Done()
			buf := make([]byte, chunk)
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				if err := a.receiveOne(ctx, p, dir, online, i, files[i], buf); err != nil {
					once.Do(func() { first = err; cancel() })
					return
				}
			}
		}()
	}
	group.Wait()
	if first != nil {
		return first
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	a.say("驗證完成", fmt.Sprintf("%d 個檔案的 SHA-256 均與清單一致。", len(files)))
	return nil
}

func (a *App) receiveOne(ctx context.Context, p peer, dir string, online bool, i int, f item, buf []byte) error {
	path := filepath.Join(dir, f.Name)
	if e := safeDir(filepath.Dir(path), online); e != nil {
		return e
	}
	if _, e := inspect(path, f); e == nil {
		if e = a.verify(ctx, i, path); e != nil {
			return e
		}
	} else if online && os.IsNotExist(e) {
		if e = a.transfer(ctx, p, i, path, buf); e != nil {
			return e
		}
	} else {
		return e
	}
	a.progress(i, f.Size, "SHA-256 通過")
	if online {
		c, cancel := context.WithTimeout(ctx, 3*time.Second)
		if r, e := p.get(c, fmt.Sprintf("/ack?i=%d", i)); e == nil {
			r.Body.Close()
		}
		cancel()
	}
	return nil
}
