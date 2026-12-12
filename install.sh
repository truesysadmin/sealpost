#!/bin/sh
set -eu

bin_dir=${PREFIX:-$HOME/.local}/bin
url=https://raw.githubusercontent.com/truesysadmin/sealpost/${SEALPOST_REF:-main}/sealpost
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
chmod 755 "$temp"
mv -f "$temp" "$bin_dir/sealpost"
printf 'Installed sealpost to %s/sealpost\n' "$bin_dir"

case ":${PATH-}:" in
    *:"$bin_dir":*) ;;
    *) printf 'Warning: add %s to your PATH.\n' "$bin_dir" >&2 ;;
esac
for tool in age gh; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'Warning: %s is required to use sealpost.\n' "$tool" >&2
    fi
done
