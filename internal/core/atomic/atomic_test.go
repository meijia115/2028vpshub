package atomic

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAtomicWriteAndReloadSuccess(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "test.conf")
	if err := os.WriteFile(target, []byte("old=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	validated := false
	reloaded := false
	err := AtomicWriteAndReload(WriteOptions{
		Path:    target,
		Content: []byte("new=2\n"),
		Perm:    0o640,
		Validate: func(tmpPath string) error {
			validated = true
			b, err := os.ReadFile(tmpPath)
			if err != nil || string(b) != "new=2\n" {
				return errors.New("unexpected temp content")
			}
			return nil
		},
		Reload: func() error {
			reloaded = true
			return nil
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !validated || !reloaded {
		t.Fatalf("expected validate and reload to be called")
	}
	got, _ := os.ReadFile(target)
	if string(got) != "new=2\n" {
		t.Fatalf("got %q", string(got))
	}
	info, _ := os.Stat(target)
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("expected perm 0640, got %o", info.Mode().Perm())
	}
}

func TestAtomicWriteValidateFailureKeepsOriginal(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "test.conf")
	_ = os.WriteFile(target, []byte("safe-old\n"), 0o600)

	reloaded := false
	err := AtomicWriteAndReload(WriteOptions{
		Path:    target,
		Content: []byte("broken\n"),
		Validate: func(tmpPath string) error {
			return errors.New("syntax error")
		},
		Reload: func() error {
			reloaded = true
			return nil
		},
	})
	if err == nil {
		t.Fatal("expected validate error")
	}
	if reloaded {
		t.Fatal("reload must not run when validation fails")
	}
	got, _ := os.ReadFile(target)
	if string(got) != "safe-old\n" {
		t.Fatalf("original file modified: %q", string(got))
	}
}

func TestAtomicWriteReloadFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "test.conf")
	_ = os.WriteFile(target, []byte("good-config\n"), 0o600)

	var seenDuringRollback string
	err := AtomicWriteAndReload(WriteOptions{
		Path:    target,
		Content: []byte("bad-reload-config\n"),
		Perm:    0o644,
		Reload: func() error {
			return errors.New("service failed to reload")
		},
		RollbackReload: func() error {
			b, _ := os.ReadFile(target)
			seenDuringRollback = string(b)
			return nil
		},
	})
	if err == nil {
		t.Fatal("expected reload error")
	}
	if seenDuringRollback != "good-config\n" {
		t.Fatalf("expected rollback content before RollbackReload, got %q", seenDuringRollback)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "good-config\n" {
		t.Fatalf("file not rolled back: %q", string(got))
	}
	info, _ := os.Stat(target)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("original perm not restored: %o", info.Mode().Perm())
	}
}

func TestAtomicWriteNewFileReloadFailureRemovesFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "created.conf")

	err := AtomicWriteAndReload(WriteOptions{
		Path:    target,
		Content: []byte("data\n"),
		Reload: func() error {
			return errors.New("reload boom")
		},
	})
	if err == nil {
		t.Fatal("expected reload error")
	}
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Fatalf("expected newly created file to be removed on rollback, statErr=%v", statErr)
	}
}

func TestAtomicWritePreservesFileExtension(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		filename string
		wantExt  string
	}{
		{"config.json", ".tmp.json"},
		{"config.yaml", ".tmp.yaml"},
		{"config.dae", ".tmp.dae"},
		{"config.toml", ".tmp.toml"},
		{"Caddyfile", ".tmp"},
	}

	for _, tc := range cases {
		t.Run(tc.filename, func(t *testing.T) {
			target := filepath.Join(dir, tc.filename)
			var seenTmp string
			err := AtomicWriteAndReload(WriteOptions{
				Path:    target,
				Content: []byte("ok\n"),
				Validate: func(tmpPath string) error {
					seenTmp = tmpPath
					return nil
				},
			})
			if err != nil {
				t.Fatalf("AtomicWriteAndReload(%s) 失败: %v", tc.filename, err)
			}
			base := filepath.Base(seenTmp)
			wantPrefix := "." + tc.filename + "."
			if len(base) <= len(wantPrefix)+len(tc.wantExt) || base[:len(wantPrefix)] != wantPrefix || base[len(base)-len(tc.wantExt):] != tc.wantExt {
				t.Fatalf("临时文件名 %q 不符合前缀 %q 与后缀 %q 约定", base, wantPrefix, tc.wantExt)
			}
		})
	}
}
