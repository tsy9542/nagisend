package main

import (
	"os"
	"path/filepath"
	"syscall"
)

func available(dir string) (int64, error) {
	var st syscall.Statfs_t
	e := syscall.Statfs(dir, &st)
	return int64(st.Bavail) * st.Bsize, e
}
func lock(dir string) (func(), error) {
	return lockNamed(dir, ".nagisend.lock")
}

func lockNamed(dir, name string) (func(), error) {
	f, e := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY, 0600)
	if e != nil {
		return nil, e
	}
	e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if e != nil {
		f.Close()
		return nil, e
	}
	return func() { f.Close() }, nil
}
func publish(tmp, path string) error {
	if e := os.Link(tmp, path); e != nil {
		return e
	}
	return os.Remove(tmp)
}
func show(string)                    {}
func folder(string)                  {}
func pick(file bool) (string, error) { return "", nil }
func linked(st os.FileInfo) bool     { return st.Mode()&os.ModeSymlink != 0 }

func singleLink(f *os.File) bool {
	var info syscall.Stat_t
	return syscall.Fstat(int(f.Fd()), &info) == nil && info.Nlink == 1
}
