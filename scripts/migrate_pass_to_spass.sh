#!/bin/bash
# migrate_pass_to_spass.sh
# Copies the first line (the password) of every 'pass' entry into spass.
set -uo pipefail

# Ensure spass is in your PATH
export SPASS_KEY="${SPASS_KEY:-$HOME/.config/spass/age.key}"
store="${PASSWORD_STORE_DIR:-$HOME/.password-store}"
failed=0

# Loop through existing pass secrets
while IFS= read -r -d '' gpgfile; do
    # Convert file path to service name
    rel_path="${gpgfile#"$store"/}"
    service="${rel_path%.gpg}"

    echo "Migrating: $service"

    # Decrypt with 'pass' and pipe to 'spass' using silent mode
    if ! secret=$(pass show "$service") ||
        ! printf '%s\n' "${secret%%$'\n'*}" | spass -s add "$service"; then
        echo "FAILED: $service" >&2
        failed=$((failed + 1))
    fi
done < <(find "$store" -name '*.gpg' -print0)

if [ "$failed" -gt 0 ]; then
    echo "Done with $failed error(s)." >&2
    exit 1
fi
echo "Done! Run 'spass list' to verify."
