package main

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/ini.v1"
	_ "modernc.org/sqlite"
)

const (
	dbName     = "spass.sqlite"
	legacyName = "spass.db" // INI storage used up to v1.0.1

	schemaVersion = 1

	// Writers wait for each other instead of failing with SQLITE_BUSY.
	// Transactions take the write lock immediately to avoid upgrade deadlocks.
	dsnOptions = "?_pragma=busy_timeout(10000)&_pragma=secure_delete(1)&_txlock=immediate"
)

var errNoStore = errors.New("database not found, run 'spass init' first")

// configDir returns the directory that holds the database and the default key.
func configDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	if !filepath.IsAbs(home) {
		return "", fmt.Errorf("home directory %q is not an absolute path", home)
	}
	return filepath.Join(home, ".config", "spass"), nil
}

func exists(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// storeExists reports whether there is a database, either current or legacy.
func storeExists(dir string) (bool, error) {
	// The legacy file is checked first: a concurrent migration creates the new
	// database before it renames the old one.
	for _, name := range []string{legacyName, dbName} {
		ok, err := exists(filepath.Join(dir, name))
		if ok || err != nil {
			return ok, err
		}
	}
	return false, nil
}

// countSecrets returns the number of stored secrets without creating or
// migrating anything.
func countSecrets(dir string) (int, error) {
	path := filepath.Join(dir, dbName)
	ok, err := exists(path)
	if err != nil {
		return 0, err
	}
	if ok {
		db, err := sql.Open("sqlite", path+dsnOptions)
		if err != nil {
			return 0, err
		}
		defer db.Close()
		var version, count int
		if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
			return 0, err
		}
		if version != 0 {
			err := db.QueryRow("SELECT COUNT(*) FROM secrets").Scan(&count)
			return count, err
		}
	}

	legacy := filepath.Join(dir, legacyName)
	if ok, err := exists(legacy); err != nil || !ok {
		return 0, err
	}
	cfg, err := ini.Load(legacy)
	if err != nil {
		return 0, fmt.Errorf("cannot read %s: %w", legacy, err)
	}
	return len(cfg.Section("").Keys()), nil
}

// openStore opens the database, creating it and importing the legacy INI file
// when needed. Warnings about the import are written to warn.
func openStore(dir string, warn io.Writer) (*sql.DB, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}

	path := filepath.Join(dir, dbName)
	// Create the file ourselves so that it is never readable by others.
	// SQLite gives its journal the same permissions as the database.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return nil, err
	}

	db, err := sql.Open("sqlite", path+dsnOptions)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)

	if err := setupSchema(db, filepath.Join(dir, legacyName), warn); err != nil {
		db.Close()
		return nil, fmt.Errorf("database %s: %w", path, err)
	}
	return db, nil
}

// setupSchema creates the tables and migrates the legacy file in a single
// transaction, so the store is either fully migrated or left untouched.
func setupSchema(db *sql.DB, legacy string, warn io.Writer) error {
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version == schemaVersion {
		return nil
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Another process may have done the work while we waited for the lock.
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	switch {
	case version == schemaVersion:
		return nil
	case version > schemaVersion:
		return fmt.Errorf("created by a newer version of spass (schema %d)", version)
	}

	if _, err := tx.Exec(`CREATE TABLE secrets (
		name       TEXT PRIMARY KEY,
		ciphertext BLOB NOT NULL,
		updated_at TEXT NOT NULL
	)`); err != nil {
		return err
	}

	migrate, err := exists(legacy)
	if err != nil {
		return err
	}
	count := 0
	if migrate {
		if count, err = importLegacy(tx, legacy, warn); err != nil {
			return fmt.Errorf("migration from %s failed, nothing was changed: %w", legacy, err)
		}
	}

	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	if migrate {
		backup := legacy + ".bak"
		if ok, err := exists(backup); ok || err != nil {
			backup = fmt.Sprintf("%s.%d.bak", legacy, time.Now().UnixNano())
		}
		if err := os.Rename(legacy, backup); err != nil {
			fmt.Fprintf(warn, "Warning: migrated, but could not rename %s: %v\n", legacy, err)
			return nil
		}
		if err := os.Chmod(backup, 0600); err != nil {
			fmt.Fprintf(warn, "Warning: could not restrict permissions of %s: %v\n", backup, err)
		}
		fmt.Fprintf(warn, "Migrated %d secret(s) to SQLite. Old database kept as %s\n", count, backup)
	}
	return nil
}

// importLegacy copies the ciphertexts as they are, so no key is required.
func importLegacy(tx *sql.Tx, path string, warn io.Writer) (int, error) {
	cfg, err := ini.Load(path)
	if err != nil {
		return 0, err
	}

	// Names starting with '[' were written as INI section headers by old versions.
	for _, s := range cfg.Sections() {
		if s.Name() != ini.DefaultSection {
			fmt.Fprintf(warn, "Warning: unexpected section %q in %s, its password was not stored correctly and cannot be migrated\n", s.Name(), path)
		}
	}

	keys := cfg.Section("").Keys()
	for _, k := range keys {
		enc, err := base64.StdEncoding.DecodeString(k.Value())
		if err != nil || len(enc) == 0 {
			return 0, fmt.Errorf("entry %q is damaged", k.Name())
		}
		if err := putSecret(tx, k.Name(), enc); err != nil {
			return 0, err
		}
	}
	return len(keys), nil
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func putSecret(db execer, name string, ciphertext []byte) error {
	_, err := db.Exec(`INSERT INTO secrets (name, ciphertext, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET ciphertext = excluded.ciphertext, updated_at = excluded.updated_at`,
		name, ciphertext, time.Now().UTC().Format(time.RFC3339))
	return err
}
