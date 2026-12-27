package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"
)

func setHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SPASS_KEY", "")
	return filepath.Join(home, ".config", "spass")
}

func spass(stdin string, args ...string) (string, string, error) {
	var out, errOut bytes.Buffer
	a := &app{stdin: strings.NewReader(stdin), stdout: &out, stderr: &errOut, silent: true}
	err := a.run(args)
	return out.String(), errOut.String(), err
}

func must(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	out, _, err := spass(stdin, args...)
	if err != nil {
		t.Fatalf("spass %v: %v", args, err)
	}
	return out
}

func TestSilentKeepsSecretIntact(t *testing.T) {
	setHome(t)
	must(t, "", "init")
	for in, want := range map[string]string{
		"  p w  \n":       "  p w  ",
		"a\nb\n":          "a\nb",
		"a\r\n":           "a",
		"two\n\n":         "two\n",
		"no newline":      "no newline",
		"-----KEY-----\n": "-----KEY-----",
	} {
		must(t, in, "add", "svc")
		if got := must(t, "", "show", "svc"); got != want {
			t.Errorf("input %q: got %q, want %q", in, got, want)
		}
	}
}

func TestErrors(t *testing.T) {
	setHome(t)
	for _, args := range [][]string{{"list"}, {"show", "x"}, {"remove", "x"}, {"add", "x"}} {
		if _, _, err := spass("p", args...); err == nil {
			t.Errorf("%v without a store: expected error", args)
		}
	}
	must(t, "", "init")
	for _, args := range [][]string{
		{"show", "nope"}, {"show", ""}, {"remove", "nope"}, {"bogus"}, {"add"}, {"add", "x", "-s"},
		{"add", ""}, {"add", " x"}, {"add", "x "}, {"add", "a\nb"}, {"add", "\x1b[31m"},
	} {
		if _, _, err := spass("p", args...); err == nil {
			t.Errorf("%q: expected error", args)
		}
	}
	if _, _, err := spass("\n", "add", "x"); err == nil {
		t.Error("empty password: expected error")
	}
}

func TestSpecialNames(t *testing.T) {
	setHome(t)
	must(t, "", "init")
	for _, name := range []string{"#c", "[s]", ";x", "a=b", "x:y", "a b", "пошта", "DEFAULT"} {
		must(t, name+"-pw", "add", name)
		if got := must(t, "", "show", name); got != name+"-pw" {
			t.Errorf("%q: got %q", name, got)
		}
		must(t, "", "remove", name)
	}
}

func TestInitConfirmation(t *testing.T) {
	dir := setHome(t)
	must(t, "", "init")
	must(t, "secret", "add", "svc")

	for _, answer := range []string{"", "no\n"} {
		if _, _, err := spass(answer, "init"); err == nil {
			t.Fatalf("init with answer %q must abort", answer)
		}
	}
	// A different key path must not silently wipe a non-empty database.
	t.Setenv("SPASS_KEY", filepath.Join(t.TempDir(), "other.key"))
	if _, _, err := spass("", "init"); err == nil {
		t.Fatal("init with a new key path must ask for confirmation")
	}
	t.Setenv("SPASS_KEY", filepath.Join(dir, "age.key"))
	if got := must(t, "", "show", "svc"); got != "secret" {
		t.Fatalf("secret lost: %q", got)
	}
	must(t, "yes\n", "init")
	if got := must(t, "", "list"); got != "Database is empty.\n" {
		t.Fatalf("unexpected list: %q", got)
	}
}

// writeLegacy creates a store in the v1.0.1 INI format.
func writeLegacy(t *testing.T, dir, extra string, secrets map[string]string) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	var ini strings.Builder
	for name, secret := range secrets {
		var buf bytes.Buffer
		w, err := age.Encrypt(&buf, id.Recipient())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(w, secret)
		w.Close()
		fmt.Fprintf(&ini, "%s = %s\n", name, base64.StdEncoding.EncodeToString(buf.Bytes()))
	}
	ini.WriteString(extra)
	os.MkdirAll(dir, 0700)
	if err := os.WriteFile(filepath.Join(dir, "age.key"), []byte(id.String()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, legacyName), []byte(ini.String()), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestMigration(t *testing.T) {
	dir := setHome(t)
	writeLegacy(t, dir, "\n[s] = abc\n", map[string]string{"git": "one", "`a=b`": "two"})

	out, warn, err := spass("", "show", "git")
	if err != nil || out != "one" {
		t.Fatalf("show: %q %v", out, err)
	}
	if !strings.Contains(warn, "Migrated 2") || !strings.Contains(warn, "unexpected section") {
		t.Errorf("warnings: %q", warn)
	}
	if got := must(t, "", "show", "a=b"); got != "two" {
		t.Errorf("a=b: %q", got)
	}
	if ok, _ := exists(filepath.Join(dir, legacyName)); ok {
		t.Error("legacy file still present")
	}
	if ok, _ := exists(filepath.Join(dir, legacyName+".bak")); !ok {
		t.Error("backup missing")
	}
	if runtime.GOOS != "windows" {
		for _, name := range []string{dbName, legacyName + ".bak"} {
			info, err := os.Stat(filepath.Join(dir, name))
			if err != nil || info.Mode().Perm() != 0600 {
				t.Errorf("%s: mode %v %v", name, info.Mode(), err)
			}
		}
	}
}

func TestDamagedLegacyIsUntouched(t *testing.T) {
	for _, extra := range []string{"[broken\n", "bad = !!!\n"} {
		dir := setHome(t)
		writeLegacy(t, dir, extra, map[string]string{"git": "one"})
		before, _ := os.ReadFile(filepath.Join(dir, legacyName))

		for _, args := range [][]string{{"list"}, {"add", "new"}, {"init"}} {
			if _, _, err := spass("yes\n", args...); err == nil {
				t.Fatalf("%v: expected error", args)
			}
		}
		after, _ := os.ReadFile(filepath.Join(dir, legacyName))
		if !bytes.Equal(before, after) {
			t.Fatal("legacy file changed")
		}
	}
}

func TestParallelAddDuringMigration(t *testing.T) {
	dir := setHome(t)
	writeLegacy(t, dir, "", map[string]string{"old": "one"})

	var wg sync.WaitGroup
	for i := range 30 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := spass("v", "add", fmt.Sprintf("k%d", i)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	if got := strings.Count(must(t, "", "list"), " - "); got != 31 {
		t.Fatalf("got %d secrets, want 31", got)
	}
}
