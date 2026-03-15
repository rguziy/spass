#!/bin/bash
# migrate_pass_to_spass.sh

# Ensure spass is in your PATH
export SPASS_KEY="$HOME/.config/spass/age.key"

# Loop through existing pass secrets
find ~/.password-store -name "*.gpg" | while read gpgfile; do
    # Convert file path to service name
    rel_path="${gpgfile#$HOME/.password-store/}"
    service="${rel_path%.gpg}"
    
    echo "Migrating: $service"
    
    # Decrypt with 'pass' and pipe to 'spass' using silent mode
    pass show "$service" | ./spass -s add "$service"
done

echo "Done! Run './spass list' to verify."
