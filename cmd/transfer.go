package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// dump is the plaintext of an export file, which is a single armored age file.
// Service names are therefore encrypted together with the secrets.
type dump struct {
	Version int          `json:"version"`
	Secrets []dumpSecret `json:"secrets"`
}

type dumpSecret struct {
	Name  string `json:"name"`
	Value []byte `json:"value"` // base64 in JSON
}

const dumpVersion = 1

func encrypt(recipient age.Recipient, plain []byte) ([]byte, error) {
	buf := &bytes.Buffer{}
	w, err := age.Encrypt(buf, recipient)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decrypt(identity age.Identity, src io.Reader) ([]byte, error) {
	r, err := age.Decrypt(src, identity)
	if err != nil {
		return nil, err
	}
	// Read everything first so damaged data never yields a partial secret.
	return io.ReadAll(r)
}

// recipient prints the public key that other hosts use to export for this one.
func (a *app) recipient() error {
	id, err := a.identity()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(a.stdout, id.Recipient())
	return err
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)
	return fs.Parse(args)
}

// export writes the selected secrets, or all of them, encrypted for another key.
func (a *app) export(args []string) error {
	const usage = "usage: spass export -r <age1...> [service...]"
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	to := fs.String("r", "", "public key of the receiving host")
	if err := parseFlags(fs, args); err != nil {
		return fmt.Errorf("%w, %s", err, usage)
	}
	if *to == "" {
		return errors.New("missing recipient, " + usage)
	}
	recipient, err := age.ParseX25519Recipient(*to)
	if err != nil {
		return fmt.Errorf("invalid recipient: %w", err)
	}
	wanted := map[string]bool{}
	for _, name := range fs.Args() {
		if strings.HasPrefix(name, "-r") {
			return errors.New("flags must come before service names, " + usage)
		}
		wanted[name] = true
	}

	id, err := a.identity()
	if err != nil {
		return err
	}
	db, err := a.open()
	if err != nil {
		return err
	}
	defer db.Close()

	rows, err := db.Query("SELECT name, ciphertext FROM secrets ORDER BY name")
	if err != nil {
		return err
	}
	defer rows.Close()

	all := len(wanted) == 0
	d := dump{Version: dumpVersion}
	for rows.Next() {
		var name string
		var enc []byte
		if err := rows.Scan(&name, &enc); err != nil {
			return err
		}
		if !all && !wanted[name] {
			continue
		}
		delete(wanted, name)
		if !utf8.ValidString(name) {
			return fmt.Errorf("service name %q is not valid UTF-8", name)
		}
		plain, err := decrypt(id, bytes.NewReader(enc))
		if err != nil {
			return fmt.Errorf("cannot decrypt %q: %w", name, err)
		}
		d.Secrets = append(d.Secrets, dumpSecret{Name: name, Value: plain})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(wanted) > 0 {
		var missing []string
		for name := range wanted {
			missing = append(missing, fmt.Sprintf("%q", name))
		}
		sort.Strings(missing)
		return fmt.Errorf("service(s) not found: %s", strings.Join(missing, ", "))
	}
	if len(d.Secrets) == 0 {
		return errors.New("nothing to export")
	}

	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	// Build the whole file first so a failure never leaves a partial export.
	out := &bytes.Buffer{}
	aw := armor.NewWriter(out)
	w, err := age.Encrypt(aw, recipient)
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	if err := aw.Close(); err != nil {
		return err
	}
	if _, err := a.stdout.Write(out.Bytes()); err != nil {
		return err
	}
	fmt.Fprintf(a.stderr, "Exported %d secret(s).\n", len(d.Secrets))
	return nil
}

// readDump decrypts and checks an export file.
func readDump(identity age.Identity, data []byte) (*dump, error) {
	var src io.Reader = bytes.NewReader(data)
	if trimmed := bytes.TrimSpace(data); bytes.HasPrefix(trimmed, []byte(armor.Header)) {
		src = armor.NewReader(bytes.NewReader(trimmed))
	}
	plain, err := decrypt(identity, src)
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt the file, was it exported for this key (see 'spass recipient')? %w", err)
	}
	var d dump
	if err := json.Unmarshal(plain, &d); err != nil {
		return nil, fmt.Errorf("not a spass export: %w", err)
	}
	if d.Version != dumpVersion {
		return nil, fmt.Errorf("unsupported export version %d", d.Version)
	}
	seen := map[string]bool{}
	for _, s := range d.Secrets {
		if err := validateName(s.Name); err != nil {
			return nil, fmt.Errorf("entry %q: %w", s.Name, err)
		}
		if len(s.Value) == 0 || seen[s.Name] {
			return nil, fmt.Errorf("entry %q is empty or duplicated", s.Name)
		}
		seen[s.Name] = true
	}
	return &d, nil
}

// importDump adds the secrets of an export file in a single transaction.
func (a *app) importDump(args []string) error {
	const usage = "usage: spass import [--overwrite | --skip-existing] [file]"
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	overwrite := fs.Bool("overwrite", false, "replace existing services")
	skip := fs.Bool("skip-existing", false, "keep existing services")
	if err := parseFlags(fs, args); err != nil {
		return fmt.Errorf("%w, %s", err, usage)
	}
	if fs.NArg() > 1 || (*overwrite && *skip) {
		return errors.New(usage)
	}

	id, err := a.identity()
	if err != nil {
		return err
	}
	var data []byte
	if fs.NArg() == 1 {
		data, err = os.ReadFile(fs.Arg(0))
	} else {
		data, err = io.ReadAll(a.stdin)
	}
	if err != nil {
		return err
	}
	d, err := readDump(id, data)
	if err != nil {
		return err
	}

	db, err := openStore(a.dir, a.stderr)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var conflicts []string
	imported, skipped := 0, 0
	for _, s := range d.Secrets {
		var found bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM secrets WHERE name = ?)", s.Name).Scan(&found); err != nil {
			return err
		}
		if found && !*overwrite {
			if *skip {
				skipped++
			} else {
				conflicts = append(conflicts, fmt.Sprintf("%q", s.Name))
			}
			continue
		}
		enc, err := encrypt(id.Recipient(), s.Value)
		if err != nil {
			return err
		}
		if err := putSecret(tx, s.Name, enc); err != nil {
			return err
		}
		imported++
	}
	if len(conflicts) > 0 {
		return fmt.Errorf("already exist: %s; nothing was imported, use --overwrite or --skip-existing", strings.Join(conflicts, ", "))
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Imported %d secret(s), skipped %d.\n", imported, skipped)
	return nil
}
