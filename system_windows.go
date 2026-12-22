package main

import (
	"os"
	"os/exec"
	"path/filepath"

	"syscall"
	"unsafe"
)

var kernel = syscall.NewLazyDLL("kernel32.dll")

func available(dir string) (int64, error) {
	var bytes uint64
	p, e := syscall.UTF16PtrFromString(dir)
	if e != nil {
		return 0, e
	}
	ok, _, err := kernel.NewProc("GetDiskFreeSpaceExW").Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&bytes)), 0, 0)
	if ok == 0 {
		return 0, err
	}
	return int64(bytes), nil
}
func lock(dir string) (func(), error) {
	return lockNamed(dir, ".nagisend.lock")
}

func lockNamed(dir, name string) (func(), error) {
	p, e := syscall.UTF16PtrFromString(filepath.Join(dir, name))
	if e != nil {
		return nil, e
	}
	h, e := syscall.CreateFile(p, syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if e != nil {
		return nil, e
	}
	return func() { syscall.CloseHandle(h) }, nil
}
func publish(tmp, path string) error {
	a, e := syscall.UTF16PtrFromString(tmp)
	if e != nil {
		return e
	}
	b, e := syscall.UTF16PtrFromString(path)
	if e != nil {
		return e
	}
	return syscall.MoveFile(a, b)
}
func show(url string)   { exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", url).Start() }
func folder(dir string) { exec.Command("explorer.exe", dir).Start() }
func linked(st os.FileInfo) bool {
	return st.Sys().(*syscall.Win32FileAttributeData).FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func singleLink(f *os.File) bool {
	var info syscall.ByHandleFileInformation
	return syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info) == nil && info.NumberOfLinks == 1
}
