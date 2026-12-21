package main

import (
	"runtime"
	"syscall"
	"testing"
	"unsafe"
)

func TestWindowsDialogInitialization(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	h, _, _ := initCOM.Call(0, 6)
	if e := checkHR("COM", h); e != nil {
		t.Fatal(e)
	}
	defer uninitCOM.Call()
	for _, files := range []bool{true, false} {
		d, e := openDialog(files)
		if e != nil {
			t.Fatal(e)
		}
		var opts uint32
		h, _, _ = syscall.SyscallN(d.table[getOptions], uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(&opts)))
		d.close()
		if int32(h) < 0 || opts&0x40 == 0 || (opts&0x200 != 0) != files || (opts&0x20 != 0) == files {
			t.Fatal("incorrect picker mode", opts)
		}
	}
}
