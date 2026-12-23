package main

import "testing"

func TestCrossDriveSelection(t *testing.T) {
	if _, err := sharedSourceDir([]string{`C:\data\trades.parquet`, `D:\checks\trades.parquet.sha256`}); err == nil {
		t.Fatal("different volumes should be rejected before walking files")
	}
}
