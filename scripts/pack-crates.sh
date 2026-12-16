#!/bin/sh
set -eu

previous=$1
output=$2

if [ ! -f target/release/.crate-hashes ]; then
    if [ -f "$previous" ]; then
        cp "$previous" "$output"
    else
        tar -cf "$output" -T /dev/null
    fi
    exit 0
fi

cd target
{
    printf 'release/.crate-hashes\0'
    find release/deps -maxdepth 1 -type f \( -name '{{crate_name}}_*' -o -name 'lib{{crate_name}}_*' \) -print0
    find release/.fingerprint -mindepth 1 -maxdepth 1 -name '{{project-name}}-*' -print0
} | tar --null -cf "$output" -T -
