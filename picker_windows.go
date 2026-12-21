package main

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// Windows Common Item Dialog. Keep the COM apartment, its owner window and
// all shell objects on the same OS thread. No PowerShell child process.
var (
	ole       = syscall.NewLazyDLL("ole32.dll")
	user      = syscall.NewLazyDLL("user32.dll")
	initCOM   = ole.NewProc("CoInitializeEx")
	uninitCOM = ole.NewProc("CoUninitialize")
	createCOM = ole.NewProc("CoCreateInstance")
	freeCOM   = ole.NewProc("CoTaskMemFree")
	clsDialog = syscall.GUID{Data1: 0xdc1c5a9c, Data2: 0xe88a, Data3: 0x4dde, Data4: [8]byte{0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7}}
	iidOpen   = syscall.GUID{Data1: 0xd57c7288, Data2: 0xd4ad, Data3: 0x4768, Data4: [8]byte{0xbe, 0x02, 0x9d, 0x96, 0x95, 0x32, 0xd9, 0x60}}
)

// Method positions from shobjidl_core.h. IFileOpenDialog extends IFileDialog.
const (
	release     = 2
	showDialog  = 3
	setOptions  = 9
	getOptions  = 10
	setTitle    = 17
	getResults  = 27
	itemCount   = 7
	itemAt      = 8
	displayName = 5
)

type shellObject struct{ table *[29]uintptr }

func (o *shellObject) close() { syscall.SyscallN(o.table[release], uintptr(unsafe.Pointer(o))) }
func checkHR(op string, h uintptr) error {
	if int32(h) < 0 {
		return fmt.Errorf("%s 失敗 (0x%08X)，請直接貼上完整路徑", op, uint32(h))
	}
	return nil
}
func openDialog(files bool) (*shellObject, error) {
	var o *shellObject
	h, _, _ := createCOM.Call(uintptr(unsafe.Pointer(&clsDialog)), 0, 1, uintptr(unsafe.Pointer(&iidOpen)), uintptr(unsafe.Pointer(&o)))
	if e := checkHR("建立選擇器", h); e != nil {
		return nil, e
	}
	var flags uint32
	h, _, _ = syscall.SyscallN(o.table[getOptions], uintptr(unsafe.Pointer(o)), uintptr(unsafe.Pointer(&flags)))
	if e := checkHR("讀取設定", h); e != nil {
		o.close()
		return nil, e
	}
	// Force filesystem paths, keep the working directory, don't add to Recents.
	flags |= 0x40 | 0x8 | 0x02000000 | 0x800
	title := "Nagi · 選擇資料夾"
	if files {
		flags |= 0x200 | 0x1000
		title = "Nagi · 選擇檔案（可多選）"
	} else {
		flags |= 0x20
		flags &^= 0x1000
	}
	h, _, _ = syscall.SyscallN(o.table[setOptions], uintptr(unsafe.Pointer(o)), uintptr(flags))
	if e := checkHR("設定選擇器", h); e != nil {
		o.close()
		return nil, e
	}
	label, _ := syscall.UTF16PtrFromString(title)
	h, _, _ = syscall.SyscallN(o.table[setTitle], uintptr(unsafe.Pointer(o)), uintptr(unsafe.Pointer(label)))
	if e := checkHR("設定標題", h); e != nil {
		o.close()
		return nil, e
	}
	return o, nil
}
func (o *shellObject) pathAt(i uint32) (string, error) {
	var item *shellObject
	h, _, _ := syscall.SyscallN(o.table[itemAt], uintptr(unsafe.Pointer(o)), uintptr(i), uintptr(unsafe.Pointer(&item)))
	if e := checkHR("取得項目", h); e != nil {
		return "", e
	}
	defer item.close()
	var name *uint16
	h, _, _ = syscall.SyscallN(item.table[displayName], uintptr(unsafe.Pointer(item)), 0x80058000, uintptr(unsafe.Pointer(&name)))
	if e := checkHR("讀取路徑", h); e != nil {
		return "", e
	}
	defer freeCOM.Call(uintptr(unsafe.Pointer(name)))
	n, _, _ := kernel.NewProc("lstrlenW").Call(uintptr(unsafe.Pointer(name)))
	if n == 0 || n > 32767 {
		return "", errors.New("請選擇本機檔案或資料夾")
	}
	return syscall.UTF16ToString(unsafe.Slice(name, int(n))), nil
}
func pick(files bool) (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	h, _, _ := initCOM.Call(0, 6) // COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE
	if e := checkHR("初始化 Windows 選擇器", h); e != nil {
		return "", e
	}
	defer uninitCOM.Call()
	d, e := openDialog(files)
	if e != nil {
		return "", e
	}
	defer d.close()
	// A topmost owner keeps the modal picker above the browser without
	// attaching to or disabling another process's browser window.
	class, _ := syscall.UTF16PtrFromString("STATIC")
	label, _ := syscall.UTF16PtrFromString("Nagi")
	width, _, _ := user.NewProc("GetSystemMetrics").Call(0)
	height, _, _ := user.NewProc("GetSystemMetrics").Call(1)
	owner, _, err := user.NewProc("CreateWindowExW").Call(0x88, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(label)), 0x90000000, width/2, height/2, 1, 1, 0, 0, 0, 0)
	if owner == 0 {
		return "", fmt.Errorf("建立選檔視窗失敗，請貼上完整路徑。%v", err)
	}
	defer user.NewProc("DestroyWindow").Call(owner)
	user.NewProc("SetForegroundWindow").Call(owner)
	h, _, _ = syscall.SyscallN(d.table[showDialog], uintptr(unsafe.Pointer(d)), owner)
	if uint32(h) == 0x800704c7 {
		return "", nil
	}
	if e := checkHR("開啟選擇器", h); e != nil {
		return "", e
	}
	var list *shellObject
	h, _, _ = syscall.SyscallN(d.table[getResults], uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(&list)))
	if e := checkHR("取得清單", h); e != nil {
		return "", e
	}
	defer list.close()
	var count uint32
	h, _, _ = syscall.SyscallN(list.table[itemCount], uintptr(unsafe.Pointer(list)), uintptr(unsafe.Pointer(&count)))
	if e := checkHR("取得項目數", h); e != nil {
		return "", e
	}
	if count > 10000 {
		return "", errors.New("最多可選一萬個檔案")
	}
	var paths []string
	for i := uint32(0); i < count; i++ {
		p, e := list.pathAt(i)
		if e != nil {
			return "", e
		}
		paths = append(paths, p)
	}
	return strings.Join(paths, "\n"), nil
}
