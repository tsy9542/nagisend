package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// The directory label is for humans. Only the full manifest authorizes reuse.
func batchFolder(base, id string, files []item) string {
	for _, prefix := range []string{"NagiSend-", "Nagi-"} {
		old := filepath.Join(base, prefix+id[:20])
		if _, e := os.Lstat(old); !os.IsNotExist(e) {
			return old
		}
	}
	label, _, _ := strings.Cut(files[0].Name, "/")
	for _, f := range files[1:] {
		name, _, _ := strings.Cut(f.Name, "/")
		if name != label {
			label = fmt.Sprintf("%d 個檔案", len(files))
			break
		}
	}
	if r := []rune(label); len(r) > 36 {
		label = string(r[:36])
	}
	return filepath.Join(base, "Nagi - "+label+" - "+id[:10])
}
func destination(base, id string, files []item, direct bool) (string, error) {
	if len(id) != 64 || len(files) == 0 {
		return "", errors.New("請先預覽清單")
	}
	dir, err := splitDir(base)
	if err != nil {
		return "", err
	}
	if !direct {
		dir = batchFolder(dir, id, files)
	}
	if filepath.Dir(dir) == dir {
		return "", errors.New("請勿使用磁碟根目錄直接收件")
	}
	if _, err = os.Lstat(dir); os.IsNotExist(err) {
		return dir, nil
	} else if err != nil {
		return "", err
	}
	if err = safeDir(dir, false); err != nil {
		return "", err
	}
	path := filepath.Join(dir, record)
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		folder, e := os.Open(dir)
		if e != nil {
			return "", e
		}
		defer folder.Close()
		if _, e = folder.Readdirnames(1); e == io.EOF {
			return dir, nil
		} else if e != nil {
			return "", e
		}
		return "", errors.New("目錄已有其他資料，請選空資料夾或改用獨立批次")
	}
	if err != nil {
		return "", err
	}
	raw, e := json.Marshal(files)
	if e != nil || linked(st) || !st.Mode().IsRegular() || st.Size() != int64(len(raw)) {
		return "", errors.New("收件目錄的紀錄不符，請改選空資料夾")
	}
	actual, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(raw, actual) {
		return "", errors.New("這裡已有不同批次，請改選空資料夾")
	}
	return dir, nil
}
func storeManifest(dir string, files []item) error {
	b, e := json.Marshal(files)
	if e != nil || len(b) > limit {
		return errors.New("清單過大或格式不符")
	}
	path := filepath.Join(dir, record)
	if st, e := os.Lstat(path); e == nil {
		if !linked(st) && st.Mode().IsRegular() && st.Size() == int64(len(b)) {
			if data, e := os.ReadFile(path); e == nil && bytes.Equal(data, b) {
				return nil
			}
		}
		return errors.New("目錄清單不符，未覆寫")
	} else if !os.IsNotExist(e) {
		return e
	}
	temp, e := stageFile(dir, ".nagisend.tmp-*", b)
	if e != nil {
		return e
	}
	defer os.Remove(temp)
	return publish(temp, path)
}
func checkPartial(f *os.File) error {
	info, e := f.Stat()
	if e != nil {
		return e
	}
	at, e := os.Lstat(f.Name())
	if e != nil || linked(at) || !info.Mode().IsRegular() || !os.SameFile(at, info) || !singleLink(f) {
		return errors.New("暫存檔或紀錄含連結，為保護原始資料已停止")
	}
	return nil
}
