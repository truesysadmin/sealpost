#!/bin/sh
set -eu

die() { printf 'sealpost: %s\n' "$*" >&2; exit 1; }

bin_dir=${PREFIX:-$HOME/.local}/bin
ref=${SEALPOST_REF:-main}
case "$ref" in
    ''|-*|*..*|*[!A-Za-z0-9._/-]*) printf 'sealpost: invalid SEALPOST_REF: %s\n' "$ref" >&2; exit 1 ;;
esac
url=https://raw.githubusercontent.com/truesysadmin/sealpost/$ref/sealpost
mkdir -p "$bin_dir"
temp=$(mktemp "$bin_dir/.sealpost.XXXXXX")
trap 'rm -f "$temp"' 0
trap 'exit 1' HUP INT TERM

if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$temp"
elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$temp" "$url"
else
    printf '%s\n' 'sealpost: curl or wget is required to install.' >&2
    exit 1
fi
if ! { [ "$(head -n 1 "$temp")" = '#!/usr/bin/env bash' ] &&
    [ "$(tail -n 1 "$temp")" = 'esac' ] &&
    [ "$(wc -c < "$temp")" -gt 10000 ]; }; then
    die 'Downloaded script is incomplete.'
fi
if command -v bash >/dev/null 2>&1 && ! bash -n "$temp"; then
    die 'Downloaded script is invalid.'
fi
chmod 755 "$temp"
mv -f "$temp" "$bin_dir/sealpost"
version=$("$bin_dir/sealpost" --version)
printf 'Installed %s (%s)\n' "$bin_dir/sealpost" "$version"

if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    if check_output=$("$bin_dir/sealpost" check 2>&1); then
        printf '%s\n' "$check_output"
    else
        printf '%s\n' "$check_output"
        printf '%s\n' 'Warning: install finished, but fix the key before use.' >&2
    fi
fi
found=$(command -v sealpost 2>/dev/null || true)
if [ -n "$found" ] && [ "$found" != "$bin_dir/sealpost" ]; then
    printf 'Warning: sealpost on your PATH is %s; put %s first in PATH.\n' "$found" "$bin_dir" >&2
fi

case ":${PATH-}:" in
    *:"$bin_dir":*) ;;
    *) printf 'Warning: add %s to your PATH.\n' "$bin_dir" >&2 ;;
esac
for tool in age gh; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'Warning: %s is required to use sealpost.\n' "$tool" >&2
    fi
done
