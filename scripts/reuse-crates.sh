#!/bin/sh
set -eu

hashes=target/release/.crate-hashes
previous=$(mktemp)
current=$(mktemp)

hash_of() {
    find "$1" -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1
}

if [ -f "$hashes" ]; then
    mv "$hashes" "$previous"
fi

for crate in crates/*/; do
    name=$(basename "$crate")
    line="$name $(hash_of "$crate")"
    echo "$line" >> "$current"
    if grep -qxF "$line" "$previous"; then
        find "$crate" -type f -exec touch -d '2000-01-01' {} +
        echo "reused: $name"
    else
        find "$crate" -type f -exec touch {} +
        echo "changed: $name"
    fi
done
find src -type f -exec touch {} +

cargo build --release --locked

mv "$current" "$hashes"
