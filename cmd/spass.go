package main

import (
	"bufio"
	"bytes"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"filippo.io/age"
	"golang.org/x/term"
)

var version = "dev" // set by the Makefile via -ldflags

// app holds the streams of one invocation.
type app struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	dir            string // database and default key directory
	keyPath        string
	silent         bool
}

// Main entry point. Every failure is reported to stderr with exit code 1.
func main() {
	keyFlag := flag.String("key", "", "Path to age secret key")
	verFlag := flag.Bool("version", false, "Print version information")
	silentFlag := flag.Bool("s", false, "Silent mode (read the password from stdin)")
	flag.Usage = func() { printUsage(os.Stderr) }
	flag.Parse()

	if *verFlag {
		fmt.Printf("spass version %s\n", version)
		return
	}

	a := &app{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, keyPath: *keyFlag, silent: *silentFlag}
	if err := a.run(flag.Args()); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

// run executes a single command: "init", "list", "add", "show" or "remove".
func (a *app) run(args []string) error {
	if len(args) == 0 {
		printUsage(a.stdout)
		return nil
	}

	command := args[0]
	// Number of arguments including the command; -1 means no upper limit.
	limits := map[string][2]int{
		"init": {1, 1}, "list": {1, 1}, "recipient": {1, 1},
		"add": {2, 2}, "show": {2, 2}, "remove": {2, 2},
		"export": {1, -1}, "import": {1, -1},
	}
	limit, known := limits[command]
	if !known {
		printUsage(a.stderr)
		return fmt.Errorf("unknown command %q", command)
	}
	if len(args) < limit[0] || (limit[1] >= 0 && len(args) > limit[1]) {
		usage := "spass " + command
		if limit[0] == 2 {
			usage += " <service>"
		}
		return fmt.Errorf("wrong number of arguments, usage: %s", usage)
	}

	dir, err := configDir()
	if err != nil {
		return err
	}
	a.dir = dir
	if a.keyPath == "" {
		a.keyPath = os.Getenv("SPASS_KEY")
	}
	if a.keyPath == "" {
		a.keyPath = filepath.Join(dir, "age.key")
	}

	switch command {
	case "init":
		return a.initStore()
	case "list":
		return a.list()
	case "add":
		return a.add(args[1])
	case "show":
		return a.show(args[1])
	case "recipient":
		return a.recipient()
	case "export":
		return a.export(args[1:])
	case "import":
		return a.importDump(args[1:])
	default:
		return a.remove(args[1])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `spass v%s - Simple Password Manager (Automation Friendly)
Usage:
  spass [--key path] [-s] <command> [service]

Commands:
  init             Initialize a new key and database
  list             List all services in the database
  add <service>    Add/Update a password for a service
  show <service>   Decrypt and print password to stdout
  remove <service> Remove a service from the database
  recipient        Print the public key of this host
  export -r <age1...> [service...]
                   Export all or the listed secrets for another key
  import [--overwrite | --skip-existing] [file]
                   Import an export file (stdin if no file)

Options:
  --key string     Path to age.key (overrides SPASS_KEY env)
  --version        Show version
  -s               Read the password from stdin until EOF (for add)
`, version)
}

// open returns the existing store, or errNoStore.
func (a *app) open() (*sql.DB, error) {
	ok, err := storeExists(a.dir)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errNoStore
	}
	return openStore(a.dir, a.stderr)
}

func (a *app) identity() (*age.X25519Identity, error) {
	data, err := os.ReadFile(a.keyPath)
	if err != nil {
		return nil, fmt.Errorf("cannot read identity key: %w", err)
	}
	id, err := age.ParseX25519Identity(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("invalid age key format in %s", a.keyPath)
	}
	return id, nil
}

// initStore creates a new key and an empty database. It asks for confirmation
// if a key already exists or the database holds any secrets.
func (a *app) initStore() error {
	keyExists, err := exists(a.keyPath)
	if err != nil {
		return err
	}

	// Nothing is created or migrated before the user confirms.
	count, err := countSecrets(a.dir)
	if err != nil {
		return err
	}

	// Work on the target of a symlinked key, so the backup stays next to it.
	keyPath := a.keyPath
	if keyExists {
		if keyPath, err = filepath.EvalSymlinks(a.keyPath); err != nil {
			return err
		}
	}
	oldPath := keyPath + ".old"
	if ok, err := exists(oldPath); err != nil {
		return err
	} else if ok {
		return fmt.Errorf("%s is left from an interrupted init, restore or delete it first", oldPath)
	}

	if keyExists || count > 0 {
		if keyExists {
			fmt.Fprintf(a.stderr, "⚠ Key exists at %s.\n", a.keyPath)
		}
		if count > 0 {
			fmt.Fprintf(a.stderr, "⚠ Database holds %d secret(s), they will be deleted.\n", count)
		}
		fmt.Fprint(a.stderr, "Overwrite? (type 'yes'): ")
		line, err := bufio.NewReader(a.stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if strings.TrimSpace(line) != "yes" {
			return errors.New("aborted, nothing was changed")
		}
	}

	id, err := age.GenerateX25519Identity()
	if err != nil {
		return err
	}

	var oldKey []byte
	if keyExists {
		if oldKey, err = os.ReadFile(keyPath); err != nil {
			return err
		}
	}
	db, err := openStore(a.dir, a.stderr)
	if err != nil {
		return err
	}
	defer db.Close()

	// The old secrets are deleted only if the new key is written successfully.
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM secrets"); err != nil {
		return err
	}
	// Until the commit succeeds the old key stays on disk as age.key.old.
	if keyExists {
		if err := writeKey(oldPath, string(oldKey)); err != nil {
			return fmt.Errorf("cannot save the old key: %w", err)
		}
	}
	if err := writeKey(a.keyPath, id.String()+"\n"); err != nil {
		os.Remove(oldPath)
		return fmt.Errorf("cannot write key: %w", err)
	}
	if err := tx.Commit(); err != nil {
		if keyExists {
			if restoreErr := os.Rename(oldPath, keyPath); restoreErr != nil {
				return fmt.Errorf("%w; the old key is in %s", err, oldPath)
			}
		}
		return err
	}
	if keyExists {
		if err := os.Remove(oldPath); err != nil {
			fmt.Fprintf(a.stderr, "Warning: could not delete %s: %v\n", oldPath, err)
		}
	}

	fmt.Fprintf(a.stdout, "✨ Store initialized.\nKey location: %s\nPublic Recipient: %s\n", a.keyPath, id.Recipient())
	return nil
}

// writeKey atomically replaces the key file with mode 0600. A symlinked key
// (for example on a removable drive) is written through the link.
func writeKey(path, content string) error {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		path = target
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".age.key-*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())

	_, err = tmp.WriteString(content)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (a *app) list() error {
	db, err := a.open()
	if err != nil {
		return err
	}
	defer db.Close()

	rows, err := db.Query("SELECT name FROM secrets ORDER BY name")
	if err != nil {
		return err
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	if len(names) == 0 {
		fmt.Fprintln(a.stdout, "Database is empty.")
		return nil
	}
	fmt.Fprintln(a.stdout, "Services:")
	for _, name := range names {
		fmt.Fprintf(a.stdout, " - %s\n", name)
	}
	return nil
}

// validateName rejects names that are easy to mistype or can garble a terminal.
func validateName(name string) error {
	switch {
	case name == "":
		return errors.New("service name cannot be empty")
	case !utf8.ValidString(name):
		return errors.New("service name must be valid UTF-8")
	case strings.TrimSpace(name) != name:
		return errors.New("service name cannot start or end with whitespace")
	case strings.IndexFunc(name, unicode.IsControl) >= 0:
		return errors.New("service name cannot contain control characters")
	}
	return nil
}

// readPassword prompts on a terminal. In silent mode it takes the whole stdin
// and strips only one trailing line break.
func (a *app) readPassword(service string) ([]byte, error) {
	if a.silent {
		data, err := io.ReadAll(a.stdin)
		if err != nil {
			return nil, fmt.Errorf("cannot read password: %w", err)
		}
		if trimmed, ok := bytes.CutSuffix(data, []byte("\n")); ok {
			data = bytes.TrimSuffix(trimmed, []byte("\r"))
		}
		return data, nil
	}

	fmt.Fprintf(a.stdout, "Enter password for [%s]: ", service)
	data, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(a.stdout)
	if err != nil {
		return nil, fmt.Errorf("cannot read password (use -s for piped input): %w", err)
	}
	return data, nil
}

// add encrypts a password for the key's recipient and stores it.
func (a *app) add(service string) error {
	if err := validateName(service); err != nil {
		return err
	}
	id, err := a.identity()
	if err != nil {
		return err
	}
	pass, err := a.readPassword(service)
	if err != nil {
		return err
	}
	if len(pass) == 0 {
		return errors.New("password cannot be empty")
	}

	enc, err := encrypt(id.Recipient(), pass)
	if err != nil {
		return err
	}

	db, err := openStore(a.dir, a.stderr)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := putSecret(db, service, enc); err != nil {
		return fmt.Errorf("cannot save secret: %w", err)
	}
	if !a.silent {
		fmt.Fprintln(a.stdout, "✅ Saved.")
	}
	return nil
}

// show decrypts a password and prints it to stdout.
func (a *app) show(service string) error {
	id, err := a.identity()
	if err != nil {
		return err
	}
	db, err := a.open()
	if err != nil {
		return err
	}
	defer db.Close()

	var enc []byte
	err = db.QueryRow("SELECT ciphertext FROM secrets WHERE name = ?", service).Scan(&enc)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("service %q not found", service)
	}
	if err != nil {
		return err
	}

	plain, err := decrypt(id, bytes.NewReader(enc))
	if err != nil {
		return fmt.Errorf("decryption failed, wrong key? %w", err)
	}
	if _, err := a.stdout.Write(plain); err != nil {
		return err
	}
	// If stdout is a terminal, add a newline for readability
	if f, ok := a.stdout.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprintln(a.stdout)
	}
	return nil
}

func (a *app) remove(service string) error {
	db, err := a.open()
	if err != nil {
		return err
	}
	defer db.Close()

	res, err := db.Exec("DELETE FROM secrets WHERE name = ?", service)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("service %q does not exist", service)
	}
	fmt.Fprintf(a.stdout, "❌ Service '%s' removed.\n", service)
	return nil
}
