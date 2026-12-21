package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBatchDestination(t *testing.T) {
	files := []item{{Name: "study7/data.parquet", Size: 1, Hash: strings.Repeat("0", 64)}}
	id := strings.Repeat("a", 64)
	base := t.TempDir()
	dir, e := destination(base, id, files, false)
	if e != nil || !strings.Contains(filepath.Base(dir), "study7") {
		t.Fatal(dir, e)
	}
	if e = os.Mkdir(filepath.Join(base, "Nagi-"+id[:20]), 0700); e != nil {
		t.Fatal(e)
	}
	dir, e = destination(base, id, files, false)
	if e != nil || filepath.Base(dir) != "Nagi-"+id[:20] {
		t.Fatal("legacy resume", e)
	}
	if _, e = destination(base, id, files, true); e == nil {
		t.Fatal("mixed destination")
	}
	direct, e := destination(dir, id, files, true)
	if e != nil || direct != dir {
		t.Fatal("direct", e)
	}
	if e = storeManifest(dir, files); e != nil {
		t.Fatal(e)
	}
	if _, e = destination(dir, id, files, true); e != nil {
		t.Fatal("same batch", e)
	}
	files[0].Size++
	if _, e = destination(dir, id, files, true); e == nil {
		t.Fatal("other batch")
	}
	if e = storeManifest(dir, files); e == nil {
		t.Fatal("manifest replaced")
	}
}
func TestLinkedPartial(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "part")
	f, e := os.Create(path)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = checkPartial(f); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(path, filepath.Join(dir, "copy")); e != nil {
		t.Skip(e)
	}
	if checkPartial(f) == nil {
		t.Fatal("duplicate link to partial accepted")
	}
}
