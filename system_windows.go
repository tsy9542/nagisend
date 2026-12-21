package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	p, e := syscall.UTF16PtrFromString(filepath.Join(dir, ".nagisend.lock"))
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
func pick(file bool) (string, error) {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-STA", "-Command", `[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Add-Type -AssemblyName System.Windows.Forms; $f=New-Object Windows.Forms.FolderBrowserDialog; $f.ShowNewFolderButton=$true; if ($f.ShowDialog() -eq 'OK'){[Console]::WriteLine($f.SelectedPath)}`)
	if file {
		cmd.Args[len(cmd.Args)-1] = `[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Add-Type -AssemblyName System.Windows.Forms; $f=New-Object Windows.Forms.OpenFileDialog; $f.Multiselect=$true; if ($f.ShowDialog() -eq "OK"){foreach($path in $f.FileNames){[Console]::WriteLine($path)}}`
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	b, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("無法開啟資料夾選擇器，請直接貼上完整路徑")
	}
	return strings.ReplaceAll(strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff")), "\r\n", "\n"), nil
}
func linked(st os.FileInfo) bool {
	return st.Sys().(*syscall.Win32FileAttributeData).FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
