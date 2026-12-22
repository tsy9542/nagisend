package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// PM1 files stay read-only. A normal, independent NS1 batch receives
// verified blocks so cancellation never consumes the original checkpoint.
type legacyReader struct {
	file   *os.File
	hashes []byte
}

func legacyFile(path string, maximum int64) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil || linked(st) || !st.Mode().IsRegular() || st.Size() > maximum {
		return nil, fmt.Errorf("找不到安全的舊版檔案 %s，請選含 .pmbridge.part 與 .sha256 的資料夾", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if err = checkPartial(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func openLegacy(base string, files []item) (*legacyReader, error) {
	if len(files) != 1 || validate(files) != nil || strings.Contains(files[0].Name, "/") {
		return nil, errors.New("舊版匯入只接受單一檔案。請在傳送端直接選未傳完的原始檔")
	}
	if err := safeDir(base, false); err != nil {
		return nil, err
	}
	f := files[0]
	path := filepath.Join(base, f.Name+".pmbridge.part")
	j, err := legacyFile(path+".sha256", 1<<20)
	if err != nil {
		return nil, err
	}
	defer j.Close()
	data, err := io.ReadAll(io.LimitReader(j, 1<<20))
	header := []byte("PM1 " + f.Hash + "\n")
	if err != nil || !bytes.HasPrefix(data, header) {
		return nil, errors.New("舊版紀錄與傳送端的 SHA-256 不符，請選原始版本")
	}
	part, err := legacyFile(path, f.Size)
	if err != nil {
		return nil, err
	}
	hashes := data[len(header):]
	st, err := part.Stat()
	if err != nil || len(hashes) < sha256.Size || st.Size() < min(int64(chunk), f.Size) || f.Size == 0 {
		part.Close()
		return nil, errors.New("舊版沒有可沿用的完整區塊")
	}
	return &legacyReader{part, hashes}, nil
}

// Stop at the first damaged or uncommitted block, including torn writes.
func (r *legacyReader) read(block []byte, off int64) (bool, error) {
	pos := off / chunk * sha256.Size
	if pos+sha256.Size > int64(len(r.hashes)) {
		return false, nil
	}
	_, err := r.file.ReadAt(block, off)
	if err == io.EOF {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return sha256.Sum256(block) == [32]byte(r.hashes[pos:pos+sha256.Size]), nil
}

func receiveDestination(base, id string, files []item, direct, legacy bool) (string, error) {
	if legacy {
		if direct {
			return "", errors.New("舊版匯入必須使用獨立批次")
		}
		dir, err := splitDir(base)
		if err != nil {
			return "", err
		}
		r, err := openLegacy(dir, files)
		if err != nil {
			return "", err
		}
		r.file.Close()
	}
	return destination(base, id, files, direct)
}
