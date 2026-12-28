# 📧 spass (Simple Pass)

**spass** is a minimalist, zero-dependency password manager written in Go. It is designed specifically for system administrators and automation tasks (like cron jobs) where non-interactive access to secrets is required without sacrificing modern encryption standards.

Unlike traditional managers, `spass` eliminates the need for GPG agents or complex background daemons by using the **age** (Actually Good Encryption) format.

## 🌟 Key Features
- **Zero Interactivity**: No PINs or master passwords required during runtime (if configured).
- **Single File Database**: All secrets are stored in a single SQLite file (`spass.sqlite`). Passwords are encrypted, service names are not.
- **Portable**: Compiled into a single static binary. No dependencies required on the host system.
- **Flexible Identity**: Specify your private key via CLI flags, environment variables, or default paths.
- **Audit-Friendly**: Clean, minimal Go code that uses official, well-audited encryption libraries.

## 🚀 Getting Started

### Installation
Build the binary from source:
```bash
make build   # host binary in dist/
make all     # zip archives for all platforms in dist/
# or 
go build -o spass ./cmd
```

## 📌 Initializing the Store
Create a new age key and an empty database.
```bash
spass init
```
*Note: This asks you to type `yes` if a key already exists or the database is not empty.*

## 🛠 Managing Secrets

### Add a secret:
```bash
spass add gitpass
```
*You will be prompted to enter the password.*

With `-s` the password is read from stdin until EOF. Only one trailing line break is removed, so spaces and multiline secrets are kept:
```bash
spass -s add sshkey < id_ed25519
```

### Retrieve a secret (for automation):
```bash
# Direct output to stdout
spass show gitpass

# Usage in a script
MY_PASS=$(spass show gitpass)
```

Every failure prints a message to stderr and returns a non-zero exit code. Note that `$(...)` strips trailing line breaks from a multiline secret.

### Remove a secret:
```bash
spass remove gitpass
```
### Lists all stored services:
```bash
spass list
```

## 🔁 Moving Secrets Between Hosts
No private key has to be shared. The export is encrypted for the public key of the receiving host.

```bash
# on the new host
spass init
spass recipient                              # prints age1...

# on the old host
spass export -r age1... > dump.age           # everything
spass export -r age1... git smtp > dump.age  # only the listed services

# on the new host
spass import dump.age
```

The export is a text (armored age) file that also hides the service names. If a service already exists, `import` changes nothing and lists it. Use `--overwrite` or `--skip-existing` to continue. In Windows PowerShell 5 use `cmd` for the redirection, because PowerShell re-encodes the file.

To back up a host, keep a copy of `age.key` and `spass.sqlite` while no write is running.

## 🔐 Security & Architecture

### Encryption
Secrets are encrypted using `X25519` recipients (age format) and stored in an SQLite database, which makes concurrent writes safe.

### Upgrading from 1.0.1
The old INI database `spass.db` is imported into `spass.sqlite` automatically on first use, no key is needed. The old file is kept as `spass.db.bak`. Delete it once you have verified the result.

### Key Management
`spass` looks for your private key (`age.key`) in the following priority:
1. **CLI Flag**: `--key /path/to/age.key`
2. **Env Var**: `SPASS_KEY=/secret/path/age.key`
3. **Default**: `~/.config/spass/age.key`

### Responsibility Model
The program operates on a `Local Trust` model. Security is enforced by the operating system's file permissions (`chmod 600`) or physical isolation (e.g., keeping the key on a RAM-disk or encrypted USB).
* **Against Disk Theft**: If the `spass.sqlite` is stolen without the age.key, your data remains secure.
* **Against Local Admin**: A root/admin user can always see process memory or environment variables; `spass` is designed for trusted server environments.

## 🚀 Migration from `pass` (GPG)

The repository includes a helper script `./scripts/migrate_pass_to_spass.sh` to automate the transition from a standard GPG-based password store to **spass**.

### How it works:
1. It scans your `~/.password-store` for `.gpg` files.
2. It uses your system's `pass` command to decrypt secrets.
3. It pipes the first line of each entry into `spass add` using **Silent Mode (`-s`)**.

### Usage:
1. Ensure your GPG agent is running (so you don't type your master password for every single entry).
2. Run the migration:
```bash
   chmod +x migrate_pass_to_spass.sh
   ./migrate_pass_to_spass.sh
```
3. Verify the result:
```bash
spass list
```
*Note: After migration, you can safely disable `gpg-agent` and remove your GPG keys from the server. Your new workflow will rely solely on the `age.key`.*

## 📄 License
This project is licensed under the MIT License.
