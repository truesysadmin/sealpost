# sealpost

Encrypt secrets and files with age to recipients' GitHub SSH public keys, then
share ciphertext through a secret gist by default. Recipients
decrypt with their SSH private keys.

## Requirements

- `age`, `gh` (authenticate with `gh auth login`), and Bash >= 3.2.
- Clipboard support: macOS `pbcopy`/`pbpaste`, Wayland `wl-copy`/`wl-paste`, or
  `xclip`; auto-clear also needs `shasum` or `sha256sum`.
- `jq` is required only for tests, which also use `ssh-keygen`.

## Install

Homebrew:
```sh
brew install truesysadmin/tap/sealpost
```

Or install to `~/.local/bin` (override with `PREFIX`):
```sh
curl -fsSL https://raw.githubusercontent.com/truesysadmin/sealpost/main/install.sh | sh
```

For manual installation, copy the executable `sealpost` script to a directory
on your `PATH`.

## Usage

```sh
sealpost users add alice alice-gh "Alice A."
sealpost users add bob bob-gh "Bob B."
sealpost send alice bob
sealpost recv -i ~/.ssh/id_ed25519 -p message.txt
sealpost send -f report.pdf alice
sealpost send all
sealpost check
sealpost send --no-share alice
sealpost send --no-share -f report.pdf alice
sealpost recv <url>
sealpost recv                         # read a gist link or age armor from the clipboard
sealpost burn --older-than 1d
```

`send` reads stdin or a hidden prompt and uploads encrypted text or files as a
secret gist. Recipients receiving a gist need `gh` authenticated. On a terminal,
send copies `sealpost recv <url>` for you to paste to the recipient; `-p` or an
unavailable clipboard prints the URL. `--share` remains a compatibility no-op.
Use `--no-share` for local ciphertext: text uses the clipboard, or `-p` prints it;
`--no-share -f` writes `./<basename>.age`. Send's `-o` and `--force` require `--no-share`.

`recv` reads a file, stdin, or the clipboard. Clipboard input accepts a gist URL
inside a message, chat link, or recv command, and falls back to age armor.
Decrypted clipboard text clears after 30 seconds if unchanged. Files use private
permissions and refuse overwrites unless `--force` is supplied; `-o` selects a
destination. Shared files are limited to 5 MiB. Delete gists with `burn <url>` or
`burn --all`; `--older-than` accepts positive minutes (`m`), hours (`h`), or days (`d`).

`check` verifies that a local private key opens secrets encrypted to your own
GitHub keys. Repeat `-i` to try specific identities. `send all` expands every alias
in directory order and deduplicates resolved logins without regard to case.
The alias `all` is reserved.

`users` lists aliases; `users rm bob` removes one. `users add` checks SSH keys and
optional organization membership, fetching the profile name if omitted.
Use `--no-check` for offline additions or `--force` to replace an alias.
Run `sealpost --help` for all options, or `sealpost --version` (also `sealpost version`) for the version.

## Configuration

- `SEALPOST_ORG`: unset or empty skips membership checks; set to `example-org` to require membership visible to your authenticated account.
- `SEALPOST_IDENTITY`: private key used when no `-i` is supplied; otherwise supported keys in `~/.ssh` are discovered.
- `SEALPOST_USERS`: users file, default `~/.config/sealpost/users`.
- `SEALPOST_AUTOBURN`: shared `send` deletes your sealpost gists older than this duration, default `1d`; `off` disables cleanup.

## Security limits

- No forward secrecy: a later private key compromise can decrypt old messages and gists.
- SSH keys are not post-quantum. Only `ssh-ed25519` and `ssh-rsa` keys are supported; `ecdsa` and `sk-*` keys are unsupported.
- GitHub is trusted as the public key directory.
- Clipboard history and chat services may keep copies after clipboard clearing.
- Secret gists are unlisted, not private.
- Text cannot contain NUL bytes; use file mode for arbitrary binary data.

## Tests

```sh
./test.sh
```

## License

Apache-2.0. See [LICENSE](LICENSE).
