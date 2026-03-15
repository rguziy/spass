package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"filippo.io/age"
	"golang.org/x/term"
	"gopkg.in/ini.v1"
)

const version = "1.0.1"

var (
	home, _    = os.UserHomeDir()
	defaultDir = filepath.Join(home, ".config", "spass")
	dbPath     = filepath.Join(defaultDir, "spass.db")
)

// Main entry point for the spass program. Parses command line arguments and
// runs the corresponding command. Available commands are "init", "list", "add",
// "show", and "remove". If an invalid command is given, prints
// usage instructions to stdout.
func main() {
	keyFlag := flag.String("key", "", "Path to age secret key")
	verFlag := flag.Bool("version", false, "Print version information")
	silentFlag := flag.Bool("s", false, "Silent mode (no prompts for add)")
	flag.Parse()

	if *verFlag {
		fmt.Printf("spass version %s\n", version)
		return
	}

	args := flag.Args()
	if len(args) < 1 {
		printUsage()
		return
	}

	finalKeyPath := *keyFlag
	if finalKeyPath == "" {
		finalKeyPath = os.Getenv("SPASS_KEY")
	}
	if finalKeyPath == "" {
		finalKeyPath = filepath.Join(defaultDir, "age.key")
	}

	os.MkdirAll(defaultDir, 0700)

	switch args[0] {
	case "init":
		initStore(finalKeyPath)
	case "list":
		list()
	case "add":
		if len(args) < 2 {
			fmt.Println("Error: Missing service name. Usage: spass add <service>")
			return
		}
		add(args[1], finalKeyPath, *silentFlag)
	case "show":
		if len(args) < 2 {
			fmt.Println("Error: Missing service name. Usage: spass show <service>")
			return
		}
		show(args[1], finalKeyPath)
	case "remove":
		if len(args) < 2 {
			fmt.Println("Error: Missing service name. Usage: spass remove <service>")
			return
		}
		remove(args[1])
	default:
		fmt.Printf("Unknown command: %s\n", args[0])
		printUsage()
	}
}

// Prints the usage instructions to stdout.
func printUsage() {
	fmt.Printf("spass  v%s - Simple Password Manager (Zero-Dependency & Automation Friendly)", version)
	fmt.Println("\nUsage:")
	fmt.Println("  spass [--key path] [-s] <command> [service]")
	fmt.Println("\nCommands:")
	fmt.Println("  init             Initialize a new key and database")
	fmt.Println("  list             List all services in the database")
	fmt.Println("  add <service>    Add/Update a password for a service")
	fmt.Println("  show <service>   Decrypt and print password to stdout")
	fmt.Println("  remove <service> Remove a service from the database")
	fmt.Println("\nOptions:")
	fmt.Println("  --key string     Path to age.key (overrides SPASS_KEY env)")
	fmt.Println("  --version        Show version")
	fmt.Println("  -s               Silent mode (no prompts for add)")
}

// Reads the identity key from the given path and returns an age.Identity.
//
// If the file does not exist, an error is printed to stderr and the program exits.
// If the file format is invalid, an error is printed to stderr and the program exits.
func getIdentity(path string) age.Identity {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Identity key not found at %s\n", path)
		os.Exit(1)
	}
	id, err := age.ParseX25519Identity(strings.TrimSpace(string(data)))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Invalid age key format\n")
		os.Exit(1)
	}
	return id
}

// Initialize a new key and database.
//
// If the key already exists, the user is prompted to confirm
// overwriting the existing key. If the user enters "yes",
// the key is overwritten. Otherwise, the function returns
// without modifying the existing key.
//
// Creates the key and database directories if they do not
// exist, and writes the key and empty database to disk.
//
// Prints the path to the key and the public recipient to stdout.
func initStore(path string) {
	if _, err := os.Stat(path); err == nil {
		fmt.Printf("⚠ Key exists at %s. Overwrite? (type 'yes'): ", path)
		var confirm string
		fmt.Scanln(&confirm)
		if confirm != "yes" {
			return
		}
	}

	id, _ := age.GenerateX25519Identity()
	os.MkdirAll(filepath.Dir(path), 0700)
	os.WriteFile(path, []byte(id.String()+"\n"), 0600)
	os.WriteFile(dbPath, []byte(""), 0600)
	fmt.Printf("✨ Store initialized.\nKey location: %s\nPublic Recipient: %s\n", path, id.Recipient().String())
}

// List all services in the database.
//
// If the database does not exist, an error is printed.
// If the database is empty, a message is printed.
// Otherwise, the list of services is printed in alphabetical order.
func list() {
	cfg, err := ini.Load(dbPath)
	if err != nil {
		fmt.Println("Error: Database not found. Run 'init' first.")
		return
	}
	keys := cfg.Section("").KeyStrings()
	if len(keys) == 0 {
		fmt.Println("Database is empty.")
		return
	}
	sort.Strings(keys)
	fmt.Println("Services:")
	for _, k := range keys {
		fmt.Printf(" - %s\n", k)
	}
}

// Add a service to the database.
//
// If the silent flag is false, the program will prompt the user to enter a
// password for the service. If the silent flag is true, the program will not
// prompt the user and will instead use the argument passed to the function.
//
// The password is encrypted using the private key stored in the file
// specified by the keyPath argument. If the keyPath argument is empty, the
// program will look for the key in the following locations, in order of
// priority:
//
// 1. CLI flag: --key /path/to/age.key
// 2. Env var: SPASS_KEY=/secret/path/age.key
// 3. Default: ~/.config/spass/age.key
//
// If the key is not found, the program will exit with an error.
//
// The encrypted password is stored in the database. If the database does
// not exist, an error is printed.
//
// If the service is successfully added, a success message is printed.
func add(service, keyPath string, silent bool) {
	var pass string
	if !silent {
		fmt.Printf("Enter password for [%s]: ", service)
		// Read password from terminal to avoid showing it
		bytePass, err := term.ReadPassword(int(syscall.Stdin))
		if err != nil {
			fmt.Println("\nError reading password")
			return
		}
		pass = string(bytePass)
		fmt.Println()
	} else {
		// Silent mode - read password from stdin
		reader := bufio.NewReader(os.Stdin)
		rawPass, _ := reader.ReadString('\n')
		pass = strings.TrimSpace(rawPass)
	}

	if pass == "" {
		fmt.Println("Error: Password cannot be empty")
		return
	}

	id := getIdentity(keyPath).(*age.X25519Identity)
	buf := &bytes.Buffer{}
	w, _ := age.Encrypt(buf, id.Recipient())
	w.Write([]byte(pass))
	w.Close()

	cfg, _ := ini.LooseLoad(dbPath)
	cfg.Section("").Key(service).SetValue(base64.StdEncoding.EncodeToString(buf.Bytes()))
	cfg.SaveTo(dbPath)
	if !silent {
		fmt.Println("✅ Saved.")
	}
}

// Show the password for a given service.
//
// The password is decrypted using the private key stored in
// the file specified by the keyPath argument. If the keyPath
// argument is empty, the program will look for the key in
// the following locations, in order of priority:
//
// 1. CLI flag: --key /path/to/age.key
// 2. Env var: SPASS_KEY=/secret/path/age.key
// 3. Default: ~/.config/spass/age.key
//
// If the key is not found, the program will exit with an error.
//
// The decrypted password is printed to stdout. If the service is
// not found, the program will exit with an error.
func show(service, keyPath string) {
	id := getIdentity(keyPath)
	cfg, err := ini.Load(dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Database not found. Run 'init' first.\n")
		return
	}

	val := cfg.Section("").Key(service).String()
	if val == "" {
		fmt.Fprintf(os.Stderr, "Error: Service '%s' not found.\n", service)
		return
	}

	enc, _ := base64.StdEncoding.DecodeString(val)
	r, err := age.Decrypt(bytes.NewReader(enc), id)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Decryption failed. Wrong key?\n")
		return
	}
	io.Copy(os.Stdout, r)
	// If stdout is a terminal, add a newline for readability
	if fileInfo, _ := os.Stdout.Stat(); (fileInfo.Mode() & os.ModeCharDevice) != 0 {
		fmt.Println()
	}
}

// Remove a service from the database.
// If the service does not exist, an error is printed.
// If the database does not exist, an error is printed.
// If the service is successfully removed, a success message is printed.
func remove(service string) {
	cfg, err := ini.Load(dbPath)
	if err != nil {
		fmt.Println("Error: Database not found.")
		return
	}
	if !cfg.Section("").HasKey(service) {
		fmt.Printf("Error: Service '%s' does not exist.\n", service)
		return
	}
	cfg.Section("").DeleteKey(service)
	cfg.SaveTo(dbPath)
	fmt.Printf("❌ Service '%s' removed.\n", service)
}
