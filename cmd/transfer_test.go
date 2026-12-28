package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportImport(t *testing.T) {
	// Destination host.
	dst := setHome(t)
	must(t, "", "init")
	recipient := strings.TrimSpace(must(t, "", "recipient"))
	dstHome := filepath.Dir(filepath.Dir(dst))

	// Source host with its own key.
	setHome(t)
	must(t, "", "init")
	must(t, "one\ntwo\n", "add", "multi")
	must(t, "  spaced  ", "add", "other")

	full := must(t, "", "export", "-r", recipient)
	if strings.Contains(full, "multi") || !strings.HasPrefix(full, "-----BEGIN AGE") {
		t.Fatalf("unexpected export: %q", full)
	}
	partial := must(t, "", "export", "-r", recipient, "other")
	for _, args := range [][]string{
		{"export"}, {"export", "-r", "bad"}, {"export", "-r", recipient, "nope"},
		{"export", "other", "-r", recipient}, {"export", "-r", recipient, "other", "nope"},
	} {
		if out, _, err := spass("", args...); err == nil || out != "" {
			t.Errorf("%v: err=%v out=%q", args, err, out)
		}
	}
	if _, _, err := spass(full, "import"); err == nil {
		t.Error("the source key must not decrypt the export")
	}

	t.Setenv("HOME", dstHome)
	t.Setenv("USERPROFILE", dstHome)
	file := filepath.Join(t.TempDir(), "dump.age")
	// Line endings may be converted while the file is copied between hosts.
	os.WriteFile(file, []byte(strings.ReplaceAll(partial, "\n", "\r\n")), 0600)
	must(t, "", "import", file)
	if got := must(t, "", "list"); got != "Services:\n - other\n" {
		t.Fatalf("partial import: %q", got)
	}

	must(t, "changed", "add", "other")
	if _, _, err := spass(full, "import"); err == nil || !strings.Contains(err.Error(), "other") {
		t.Fatalf("conflict: %v", err)
	}
	if got := must(t, "", "list"); got != "Services:\n - other\n" {
		t.Fatalf("conflict must not change anything: %q", got)
	}
	must(t, full, "import", "--skip-existing")
	if got := must(t, "", "show", "other"); got != "changed" {
		t.Errorf("skip: %q", got)
	}
	must(t, full, "import", "--overwrite")
	if got := must(t, "", "show", "other"); got != "  spaced  " {
		t.Errorf("overwrite: %q", got)
	}
	if got := must(t, "", "show", "multi"); got != "one\ntwo" {
		t.Errorf("multiline: %q", got)
	}
}

func TestAbortedInitDoesNotMigrate(t *testing.T) {
	dir := setHome(t)
	writeLegacy(t, dir, "", map[string]string{"git": "one"})
	if _, _, err := spass("no\n", "init"); err == nil {
		t.Fatal("expected abort")
	}
	if ok, _ := exists(filepath.Join(dir, legacyName)); !ok {
		t.Error("legacy file was moved")
	}
	if ok, _ := exists(filepath.Join(dir, dbName)); ok {
		t.Error("database was created")
	}
}

func TestInitKeepsOldKeyOnlyWhenInterrupted(t *testing.T) {
	dir := setHome(t)
	must(t, "", "init")
	must(t, "yes\n", "init")
	old := filepath.Join(dir, "age.key.old")
	if ok, _ := exists(old); ok {
		t.Fatal("age.key.old left behind")
	}
	os.WriteFile(old, []byte("previous"), 0600)
	if _, _, err := spass("yes\n", "init"); err == nil {
		t.Fatal("init must not overwrite age.key.old")
	}
}
