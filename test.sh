#!/usr/bin/env bash
set -euo pipefail
export SEALPOST_AUTOBURN=off

cd "$(dirname "$0")"
for tool in age ssh-keygen cmp jq; do
    command -v "$tool" >/dev/null 2>&1 || { printf 'FAIL: missing %s\n' "$tool" >&2; exit 1; }
done
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
# Fail closed if a test accidentally reaches a real service or clipboard tool.
mkdir "$test_dir/guard-bin"
for guarded_tool in gh pbcopy pbpaste wl-copy wl-paste xclip; do
    printf '#!/bin/sh\nexit 99\n' > "$test_dir/guard-bin/$guarded_tool"
    chmod +x "$test_dir/guard-bin/$guarded_tool"
done
# Child scripts use the same Bash as the test runner.
ln -s "$BASH" "$test_dir/guard-bin/bash"
export PATH="$test_dir/guard-bin:$PATH"
failures=0
export SEALPOST_USERS="$test_dir/users-dir/users"

check() {
    local name=$1
    shift
    if "$@"; then
        printf 'PASS: %s\n' "$name"
    else
        printf 'FAIL: %s\n' "$name" >&2
        failures=$((failures + 1))
    fi
}

version_output() {
    local option
    for option in --version version; do
        ./sealpost "$option" > "$test_dir/version" 2> "$test_dir/error" || return 1
        [ "$(cat "$test_dir/version")" = 'sealpost 0.2.0' ] &&
            [ ! -s "$test_dir/error" ] || return 1
    done
    ./sealpost --help > "$test_dir/help" &&
        [ "$(head -n 1 "$test_dir/help")" = 'sealpost 0.2.0' ]
}
check 'version command, flag and help header' version_output

ssh-keygen -q -t ed25519 -N '' -f "$test_dir/ed25519"
ssh-keygen -q -t rsa -b 2048 -N '' -f "$test_dir/rsa"
ssh-keygen -q -t ecdsa -N '' -f "$test_dir/ecdsa"
ssh-keygen -q -t ed25519 -N '' -f "$test_dir/wrong"
printf '%s' $'  secret with spaces, "quotes" and \'apostrophes\'\nsecond line without a final newline' > "$test_dir/plain"

round_trip() {
    local key=$1
    ./sealpost send --no-share --share -k "$test_dir/$key.pub" -p colleague < "$test_dir/plain" > "$test_dir/armor" &&
        ./sealpost recv -i "$test_dir/$key" -p "$test_dir/armor" > "$test_dir/result" &&
        cmp -s "$test_dir/plain" "$test_dir/result"
}
check 'ed25519 round trip, exact bytes' round_trip ed25519
check 'RSA round trip, exact bytes' round_trip rsa

mixed_keys() {
    cat "$test_dir/ecdsa.pub" "$test_dir/ed25519.pub" > "$test_dir/mixed.pub" &&
        ./sealpost send --no-share -k "$test_dir/mixed.pub" -p colleague < "$test_dir/plain" > "$test_dir/armor" &&
        ./sealpost recv -i "$test_dir/ed25519" -p < "$test_dir/armor" > "$test_dir/result" &&
        cmp -s "$test_dir/plain" "$test_dir/result"
}
check 'ECDSA skipped alongside ed25519' mixed_keys

unsupported_keys() {
    if ./sealpost send --no-share -k "$test_dir/ecdsa.pub" -p colleague < "$test_dir/plain" > "$test_dir/rejected" 2> "$test_dir/error"; then
        return 1
    fi
    [ ! -s "$test_dir/rejected" ]
}
check 'ECDSA-only keys rejected' unsupported_keys

chat_noise() {
    {
        printf 'A secret for you:\r\n'
        while IFS= read -r line; do printf '   %s  \r\n' "$line"; done < "$test_dir/armor"
        printf 'End of message.\r\n'
    } > "$test_dir/chat"
    ./sealpost recv -i "$test_dir/ed25519" -p "$test_dir/chat" > "$test_dir/result" &&
        cmp -s "$test_dir/plain" "$test_dir/result"
}
check 'chat noise, surrounding spaces and CRLF' chat_noise

wrong_identity() {
    if ./sealpost recv -i "$test_dir/wrong" -p "$test_dir/armor" > "$test_dir/rejected" 2> "$test_dir/error"; then
        return 1
    fi
    [ ! -s "$test_dir/rejected" ]
}
check 'wrong identity rejected' wrong_identity

empty_secret() {
    if ./sealpost send --no-share -k "$test_dir/ed25519.pub" -p colleague < /dev/null > "$test_dir/rejected" 2> "$test_dir/error"; then
        return 1
    fi
    [ ! -s "$test_dir/rejected" ]
}
check 'empty secret rejected' empty_secret

trailing_newlines() {
    printf 'line one\nline two\n\n' > "$test_dir/plain"
    round_trip ed25519
}
check 'trailing newlines preserved' trailing_newlines

multiple_identities() {
    ./sealpost recv -i "$test_dir/wrong" -i "$test_dir/ed25519" -p "$test_dir/armor" > "$test_dir/result" &&
        cmp -s "$test_dir/plain" "$test_dir/result"
}
check 'repeatable identity option' multiple_identities

missing_block() {
    if printf 'ordinary chat text\n' | ./sealpost recv -i "$test_dir/ed25519" -p > "$test_dir/rejected" 2> "$test_dir/error"; then
        return 1
    fi
    [ ! -s "$test_dir/rejected" ]
}
check 'missing armor block rejected' missing_block

script=$PWD/sealpost
mkdir "$test_dir/files" "$test_dir/source"
dd if=/dev/urandom of="$test_dir/source/random.bin" bs=1024 count=100 2>/dev/null

private_mode() {
    local mode
    mode=$(stat -f '%Lp' "$1" 2>/dev/null) || mode=$(stat -c '%a' "$1") || return 1
    [ "$mode" = 600 ]
}

binary_round_trip() (
    cd "$test_dir/files" || return 1
    "$script" send --no-share -k "$test_dir/ed25519.pub" -f "$test_dir/source/random.bin" colleague < /dev/null &&
        "$script" recv -i "$test_dir/ed25519" random.bin.age &&
        cmp -s "$test_dir/source/random.bin" random.bin &&
        private_mode random.bin
)
check '100 KB binary round trip, default names and mode 600' binary_round_trip

send_overwrite() (
    cd "$test_dir/files" || return 1
    cp random.bin.age saved.age || return 1
    if "$script" send --no-share -k "$test_dir/ed25519.pub" -f "$test_dir/source/random.bin" colleague 2> "$test_dir/error"; then
        return 1
    fi
    cmp -s random.bin.age saved.age &&
        "$script" send --no-share -k "$test_dir/ed25519.pub" -f "$test_dir/source/random.bin" --force colleague &&
        "$script" recv -i "$test_dir/ed25519" -o forced.bin random.bin.age &&
        cmp -s "$test_dir/source/random.bin" forced.bin
)
check 'send refuses overwrite, --force replaces ciphertext' send_overwrite

binary_without_suffix() (
    cd "$test_dir/files" || return 1
    cp random.bin.age ciphertext || return 1
    if "$script" recv -i "$test_dir/ed25519" ciphertext 2> "$test_dir/error"; then
        return 1
    fi
    "$script" recv -i "$test_dir/ed25519" -o explicit.bin ciphertext &&
        cmp -s "$test_dir/source/random.bin" explicit.bin
)
check 'binary input without .age requires explicit output' binary_without_suffix

recv_overwrite() (
    cd "$test_dir/files" || return 1
    printf 'keep this' > existing.bin || return 1
    if "$script" recv -i "$test_dir/ed25519" -o existing.bin random.bin.age 2> "$test_dir/error"; then
        return 1
    fi
    [ "$(cat existing.bin)" = 'keep this' ] &&
        chmod 644 existing.bin &&
        "$script" recv -i "$test_dir/ed25519" --force -o existing.bin random.bin.age &&
        cmp -s "$test_dir/source/random.bin" existing.bin &&
        private_mode existing.bin
)
check 'recv protects existing output, --force restores mode 600' recv_overwrite

recv_symlink_output() (
    cd "$test_dir/files" || return 1
    printf 'keep symlink target' > symlink-target || return 1
    ln -s symlink-target symlink-output || return 1
    if "$script" recv -i "$test_dir/ed25519" -o symlink-output random.bin.age 2> "$test_dir/error"; then
        return 1
    fi
    [ -L symlink-output ] && [ "$(cat symlink-target)" = 'keep symlink target' ]
)
check 'recv refuses existing symlink and preserves its target' recv_symlink_output

no_output_temps() {
    local path
    for path in .sealpost.*; do
        [ ! -e "$path" ] && [ ! -L "$path" ] || return 1
    done
}

force_directory_output() (
    local out operation
    cd "$test_dir/files" || return 1
    mkdir output-dir || return 1
    ln -s output-dir output-link || return 1
    for out in "$PWD/output-dir" "$PWD/output-link"; do
        for operation in send recv; do
            if [ "$operation" = send ]; then
                if "$script" send --no-share -k "$test_dir/ed25519.pub" -f "$test_dir/plain" --force -o "$out" colleague 2> "$test_dir/error"; then return 1; fi
            else
                if "$script" recv -i "$test_dir/ed25519" --force -o "$out" random.bin.age 2> "$test_dir/error"; then return 1; fi
            fi
            grep -Fxq "sealpost: Output is a directory: $out" "$test_dir/error" &&
                [ -z "$(ls -A output-dir)" ] && no_output_temps || return 1
        done
    done
)
check 'force rejects directories and directory symlinks without leaving output' force_directory_output

failed_file_decryption() (
    cd "$test_dir/files" || return 1
    if "$script" recv -i "$test_dir/wrong" -o failed.bin random.bin.age 2> "$test_dir/error"; then
        return 1
    fi
    [ ! -e failed.bin ] && no_output_temps || return 1
    # Damage the payload after the header to exercise cleanup after partial output.
    head -c 1000 random.bin.age > truncated.age || return 1
    if "$script" recv -i "$test_dir/ed25519" -o failed.bin truncated.age 2> "$test_dir/error"; then
        return 1
    fi
    [ ! -e failed.bin ] && no_output_temps
)
check 'failed file decryption removes partial output' failed_file_decryption

armored_output() {
    ./sealpost recv -i "$test_dir/ed25519" -o "$test_dir/text-output" "$test_dir/armor" &&
        cmp -s "$test_dir/plain" "$test_dir/text-output" &&
        private_mode "$test_dir/text-output" || return 1
    if ./sealpost recv -i "$test_dir/ed25519" -o "$test_dir/text-output" "$test_dir/armor" 2> "$test_dir/error"; then
        return 1
    fi
    chmod 644 "$test_dir/text-output" &&
        ./sealpost recv -i "$test_dir/ed25519" --force -o "$test_dir/text-output" "$test_dir/armor" &&
        cmp -s "$test_dir/plain" "$test_dir/text-output" &&
        private_mode "$test_dir/text-output"
}
check 'armored output file, overwrite protection and mode 600' armored_output

two_recipients() {
    cat "$test_dir/ed25519.pub" "$test_dir/wrong.pub" > "$test_dir/two.pub" &&
        ./sealpost send --no-share -k "$test_dir/two.pub" -p alice bob < "$test_dir/plain" > "$test_dir/two.armor" &&
        ./sealpost recv -i "$test_dir/ed25519" -p "$test_dir/two.armor" > "$test_dir/first-result" &&
        ./sealpost recv -i "$test_dir/wrong" -p "$test_dir/two.armor" > "$test_dir/second-result" &&
        cmp -s "$test_dir/plain" "$test_dir/first-result" &&
        cmp -s "$test_dir/plain" "$test_dir/second-result"
}
check 'two ed25519 recipients independently decrypt the same secret' two_recipients

explicit_file_output() {
    printf 'ignored stdin payload' | ./sealpost send --no-share -k "$test_dir/ed25519.pub" \
        -f "$test_dir/source/random.bin" -o "$test_dir/file with spaces.age" colleague &&
        ./sealpost recv -i "$test_dir/ed25519" -o "$test_dir/file with spaces" "$test_dir/file with spaces.age" &&
        cmp -s "$test_dir/source/random.bin" "$test_dir/file with spaces"
}
check 'explicit send --no-share output with spaces, stdin ignored' explicit_file_output

warning_filter() {
    local status
    mkdir "$test_dir/mock-bin" || return 1
    cat > "$test_dir/mock-bin/age" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' \
    'age: warning: the encrypted file could be decrypted by a future quantum computer, see https://age-encryption.org/pq-warning' \
    'age: other diagnostic' \
    'age: warning: the encrypted file could be decrypted by a future quantum computer, different warning' >&2
exit 42
EOF
    chmod +x "$test_dir/mock-bin/age" || return 1
    printf '%s\n' 'age: other diagnostic' \
        'age: warning: the encrypted file could be decrypted by a future quantum computer, different warning' \
        'sealpost: Encryption failed.' > "$test_dir/expected-error"
    status=0
    PATH="$test_dir/mock-bin:$PATH" ./sealpost send --no-share -k "$test_dir/ed25519.pub" -p colleague \
        < "$test_dir/plain" > "$test_dir/rejected" 2> "$test_dir/error" || status=$?
    [ "$status" -eq 42 ] && [ ! -s "$test_dir/rejected" ] &&
        cmp -s "$test_dir/expected-error" "$test_dir/error" || return 1
    status=0
    PATH="$test_dir/mock-bin:$PATH" ./sealpost send --no-share -k "$test_dir/ed25519.pub" \
        -f "$test_dir/source/random.bin" -o "$test_dir/failed-send.age" colleague \
        > "$test_dir/rejected" 2> "$test_dir/error" || status=$?
    [ "$status" -eq 42 ] && [ ! -s "$test_dir/rejected" ] &&
        [ ! -e "$test_dir/failed-send.age" ] &&
        cmp -s "$test_dir/expected-error" "$test_dir/error" || return 1
    printf '%s\n' 'age: other diagnostic' \
        'age: warning: the encrypted file could be decrypted by a future quantum computer, different warning' \
        'sealpost: Decryption failed.' > "$test_dir/expected-error"
    if PATH="$test_dir/mock-bin:$PATH" ./sealpost recv -i "$test_dir/ed25519" -p "$test_dir/armor" \
        > "$test_dir/rejected" 2> "$test_dir/error"; then return 1; fi
    [ ! -s "$test_dir/rejected" ] &&
        cmp -s "$test_dir/expected-error" "$test_dir/error" || return 1
    if PATH="$test_dir/mock-bin:$PATH" ./sealpost recv -i "$test_dir/ed25519" \
        -o "$test_dir/failed-recv" "$test_dir/armor" 2> "$test_dir/error"; then return 1; fi
    [ ! -e "$test_dir/failed-recv" ] &&
        cmp -s "$test_dir/expected-error" "$test_dir/error"
}
check 'send and recv filter only the exact warning and handle age failures' warning_filter

no_external_filter() {
    ! grep -n 'a''wk' sealpost
}
check 'script contains no external field processor' no_external_filter

no_clipboard_hash_argument() {
    # shellcheck disable=SC2016 # Match the literal variable reference.
    ! grep -n 'sealpost-clipboard "\$hash"' sealpost
}
check 'clipboard hash is absent from job arguments' no_clipboard_hash_argument

users_directory() {
    ./sealpost users > "$test_dir/list" &&
        [ "$(cat "$test_dir/list")" = 'No users yet. Add one: sealpost users add <alias> <github-login> [name]' ] || return 1
    ./sealpost users add --no-check alice alice-gh 'Alice A.' &&
        ./sealpost users add bob bob-gh Bob B. --no-check &&
        private_mode "$SEALPOST_USERS" || return 1
    local mode
    mode=$(stat -f '%Lp' "${SEALPOST_USERS%/*}" 2>/dev/null) || mode=$(stat -c '%a' "${SEALPOST_USERS%/*}") || return 1
    [ "$mode" = 700 ] || return 1
    printf '%s\n' 'alice  alice-gh  Alice A.' 'bob    bob-gh    Bob B.' > "$test_dir/expected-list"
    ./sealpost users > "$test_dir/list" &&
        cmp -s "$test_dir/expected-list" "$test_dir/list" || return 1
    cp "$SEALPOST_USERS" "$test_dir/saved-users" || return 1
    if ./sealpost users add --no-check alice another-login 2> "$test_dir/error"; then return 1; fi
    cmp -s "$test_dir/saved-users" "$SEALPOST_USERS" &&
        ./sealpost users add --no-check --force alice replacement 'New Name' &&
        private_mode "$SEALPOST_USERS" || return 1
    printf '%s\n' 'bob bob-gh Bob B.' 'alice replacement New Name' > "$test_dir/expected-users"
    cmp -s "$test_dir/expected-users" "$SEALPOST_USERS" || return 1
    ./sealpost users rm bob && private_mode "$SEALPOST_USERS" || return 1
    [ "$(cat "$SEALPOST_USERS")" = 'alice replacement New Name' ] || return 1
    if ./sealpost users rm unknown 2> "$test_dir/error"; then return 1; fi
    [ "$(cat "$SEALPOST_USERS")" = 'alice replacement New Name' ]
}
check 'users add/list/duplicate/force/rm and private permissions' users_directory

existing_users_parent() (
    mkdir "$test_dir/existing-users" || return 1
    chmod 755 "$test_dir/existing-users" || return 1
    cd "$test_dir/existing-users" || return 1
    SEALPOST_USERS=users "$script" users add --no-check friend friend-gh &&
        SEALPOST_USERS=users "$script" users rm friend || return 1
    local mode
    mode=$(stat -f '%Lp' . 2>/dev/null) || mode=$(stat -c '%a' .) || return 1
    [ "$mode" = 755 ] && private_mode users
)
check 'users rewrite preserves existing parent directory permissions' existing_users_parent

alias_offline_send() {
    ./sealpost send --no-share -k "$test_dir/ed25519.pub" -p alice < "$test_dir/plain" > "$test_dir/alias.armor" &&
        ./sealpost recv -i "$test_dir/ed25519" -p "$test_dir/alias.armor" > "$test_dir/result" &&
        cmp -s "$test_dir/plain" "$test_dir/result" || return 1
    ./sealpost send --no-share -k "$test_dir/ed25519.pub" -f "$test_dir/plain" -o "$test_dir/alias.age" alice \
        2> "$test_dir/alias-message" || return 1
    [[ "$(cat "$test_dir/alias-message")" = *'for alice (replacement) -> '* ]]
}
check 'offline alias send --no-share round trip and resolved status label' alias_offline_send

users_format() {
    cp "$SEALPOST_USERS" "$test_dir/saved-users" || return 1
    local alias login
    for alias in '-bad' 'bad alias' 'bad/alias'; do
        if ./sealpost users add --no-check "$alias" valid 2> "$test_dir/error"; then return 1; fi
    done
    for login in '-bad' 'bad/login' 'bad--login' 'bad-' 'abcdefghijklmnopqrstuvwxyzabcdefghijklmn'; do
        if ./sealpost users add --no-check valid "$login" 2> "$test_dir/error"; then return 1; fi
    done
    if ./sealpost users add --no-check valid login $'bad\nname' 2> "$test_dir/error"; then return 1; fi
    cmp -s "$test_dir/saved-users" "$SEALPOST_USERS" || return 1
    # Comments, tabs, CRLF and an unterminated final entry are accepted.
    printf '# friends\r\n \t\n  dotted.alias\tgithub-login\tFull Name\r\nlast last-login' > "$SEALPOST_USERS"
    ./sealpost users > "$test_dir/list" || return 1
    printf '%s\n' 'dotted.alias  github-login  Full Name' 'last          last-login    ' > "$test_dir/expected-list"
    cmp -s "$test_dir/expected-list" "$test_dir/list" &&
        ./sealpost users rm last &&
        ./sealpost users rm dotted.alias &&
        [ "$(cat "$SEALPOST_USERS")" = $'# friends\r\n \t' ]
}
check 'directory syntax, invalid input and preserved comments' users_format

online_directory() {
    mkdir "$test_dir/mock-gh" || return 1
    cat > "$test_dir/mock-gh/gh" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$GH_TEST_LOG"
case "$1 $2" in
    'auth status') exit "${GH_TEST_AUTH_STATUS:-0}" ;;
    'api user') printf '%s\n' "${GH_TEST_LOGIN:-self}"; exit 0 ;;
esac
case "$2" in
    orgs/example-org/members/outsider) exit 1 ;;
    orgs/example-org/members/*) exit 0 ;;
    users/unsupported/keys) cat "$GH_TEST_UNSUPPORTED" ;;
    users/paged/keys)
        cat "$GH_TEST_UNSUPPORTED"
        case " $* " in *' --paginate '*) cat "$GH_TEST_KEY" ;; esac ;;
    users/*/keys) cat "$GH_TEST_KEY" ;;
    users/*) printf '%s\n' 'GitHub Name' ;;
    *) exit 1 ;;
esac
EOF
    chmod +x "$test_dir/mock-gh/gh" || return 1
    export GH_TEST_LOG="$test_dir/gh-log" GH_TEST_KEY="$test_dir/ed25519.pub" GH_TEST_UNSUPPORTED="$test_dir/ecdsa.pub"
    local PATH="$test_dir/mock-gh:$PATH" SEALPOST_ORG=example-org
    export PATH SEALPOST_ORG
    ./sealpost users add online github-login &&
        [[ "$(cat "$SEALPOST_USERS")" = *'online github-login GitHub Name' ]] || return 1
    cp "$SEALPOST_USERS" "$test_dir/saved-users" || return 1
    if ./sealpost users add denied outsider 2> "$test_dir/error"; then return 1; fi
    if ./sealpost users add denied unsupported 2> "$test_dir/error"; then return 1; fi
    cmp -s "$test_dir/saved-users" "$SEALPOST_USERS" || return 1
    : > "$GH_TEST_LOG"
    ./sealpost send --no-share -p online < "$test_dir/plain" > "$test_dir/online.armor" &&
        ./sealpost recv -i "$test_dir/ed25519" -p "$test_dir/online.armor" > "$test_dir/result" &&
        cmp -s "$test_dir/plain" "$test_dir/result" || return 1
    printf '%s\n' 'api orgs/example-org/members/github-login' 'api users/github-login/keys --paginate --jq .[].key' > "$test_dir/expected-gh"
    cmp -s "$test_dir/expected-gh" "$GH_TEST_LOG" || return 1
    : > "$GH_TEST_LOG"
    SEALPOST_ORG='' ./sealpost users add unrestricted outsider 'Explicit Name' || return 1
    printf '%s\n' 'api users/outsider/keys --paginate --jq .[].key' > "$test_dir/expected-gh"
    cmp -s "$test_dir/expected-gh" "$GH_TEST_LOG" || return 1
    : > "$GH_TEST_LOG"
    unset SEALPOST_ORG
    ./sealpost users add carol outsider 'Carol C.' || return 1
    cmp -s "$test_dir/expected-gh" "$GH_TEST_LOG" || return 1
    : > "$GH_TEST_LOG"
    ./sealpost send --no-share -p carol < "$test_dir/plain" > "$test_dir/no-org.armor" || return 1
    cmp -s "$test_dir/expected-gh" "$GH_TEST_LOG"
}
check 'online validation, fetched name, alias lookup and configured org check' online_directory

paginated_recipient_keys() {
    PATH="$test_dir/mock-gh:$PATH" ./sealpost send --no-share -p paged < "$test_dir/plain" > "$test_dir/paged.armor" &&
        ./sealpost recv -i "$test_dir/ed25519" -p "$test_dir/paged.armor" > "$test_dir/result" &&
        cmp -s "$test_dir/plain" "$test_dir/result"
}
check 'recipient key lookup includes supported keys from later pages' paginated_recipient_keys

all_recipients() {
    local PATH="$test_dir/mock-gh:$PATH" SEALPOST_ORG=''
    local SEALPOST_USERS="$test_dir/all-users"
    export PATH SEALPOST_ORG SEALPOST_USERS
    printf '# recipients\nfirst github-login\nsecond other-login\nduplicate GITHUB-LOGIN' > "$SEALPOST_USERS"
    : > "$GH_TEST_LOG"
    "$script" send --no-share -p all first other-login < "$test_dir/plain" > "$test_dir/all.armor" || return 1
    printf '%s\n' 'api users/github-login/keys --paginate --jq .[].key' 'api users/other-login/keys --paginate --jq .[].key' > "$test_dir/expected-gh"
    cmp -s "$test_dir/expected-gh" "$GH_TEST_LOG" || return 1
    "$script" recv -i "$test_dir/ed25519" -p "$test_dir/all.armor" > "$test_dir/result" &&
        cmp -s "$test_dir/plain" "$test_dir/result" || return 1
    if "$script" users add --no-check all someone 2> "$test_dir/error"; then return 1; fi
    grep -q 'all is reserved' "$test_dir/error" || return 1
    printf '# empty\n' > "$SEALPOST_USERS"
    if "$script" send --no-share -k "$test_dir/ed25519.pub" -p all < "$test_dir/plain" 2> "$test_dir/error"; then return 1; fi
    grep -q 'directory is empty' "$test_dir/error" || return 1
    rm "$SEALPOST_USERS"
    if "$script" send --no-share -k "$test_dir/ed25519.pub" -p all < "$test_dir/plain" 2> "$test_dir/error"; then return 1; fi
    grep -q 'No readable users directory' "$test_dir/error"
}
check 'all expands in order, deduplicates logins, rejects empty directories and reserved alias' all_recipients

check_command() {
    local PATH="$test_dir/mock-gh:$PATH" SEALPOST_ORG=''
    local test_home="$test_dir/check-home" SEALPOST_IDENTITY=''
    export PATH SEALPOST_ORG SEALPOST_IDENTITY
    mkdir -p "$test_home/.ssh" || return 1
    cp "$test_dir/wrong" "$test_home/.ssh/a_wrong"
    cp "$test_dir/wrong.pub" "$test_home/.ssh/a_wrong.pub"
    cp "$test_dir/ed25519" "$test_home/.ssh/z_right"
    cp "$test_dir/ed25519.pub" "$test_home/.ssh/z_right.pub"
    env HOME="$test_home" "$script" check > "$test_dir/check-output" &&
        grep -Fxq 'OK: self, ~/.ssh/z_right opens secrets sent to you.' "$test_dir/check-output" &&
        [ "$(sed -n '2p' "$test_dir/check-output")" = 'sealpost 0.2.0' ] || return 1
    SEALPOST_IDENTITY="$test_dir/wrong" env HOME="$test_home" "$script" check -i "$test_dir/wrong" -i "$test_dir/ed25519" > "$test_dir/check-output" &&
        grep -Fq "$test_dir/ed25519 opens secrets" "$test_dir/check-output" || return 1
    SEALPOST_IDENTITY="$test_dir/ed25519" env HOME="$test_home" "$script" check > "$test_dir/check-output" || return 1
    if SEALPOST_IDENTITY="$test_dir/wrong" env HOME="$test_home" "$script" check > "$test_dir/rejected" 2> "$test_dir/error"; then return 1; fi
    [ ! -s "$test_dir/rejected" ] && grep -Fxq "  $test_dir/wrong" "$test_dir/error" &&
        grep -q 'None matches.*https://github.com/settings/keys' "$test_dir/error" || return 1
    if GH_TEST_LOGIN=unsupported env HOME="$test_home" "$script" check 2> "$test_dir/error"; then return 1; fi
    grep -q 'No supported SSH keys.*https://github.com/settings/keys' "$test_dir/error" || return 1
    if GH_TEST_AUTH_STATUS=1 env HOME="$test_home" "$script" check 2> "$test_dir/error"; then return 1; fi
    grep -q 'gh auth login' "$test_dir/error" || return 1
    rm "$test_home"/.ssh/*
    if env HOME="$test_home" "$script" check 2> "$test_dir/error"; then return 1; fi
    grep -q 'none found' "$test_dir/error" && [ -z "$(ls -A "$test_home/.ssh")" ]
}
check 'check discovers matching identities, respects overrides and reports key/auth failures' check_command

installer_check() {
    local PREFIX="$test_dir/install-prefix" SEALPOST_IDENTITY="$test_dir/ed25519"
    local SEALPOST_ORG='' SEALPOST_REF=v0.2.0 DOWNLOAD_SCRIPT="$script"
    local DOWNLOAD_LOG="$test_dir/download-log" PATH="$PATH" fixture tool
    mkdir -p "$test_dir/install-tools" "$test_dir/shadow-bin" || return 1
    # An isolated PATH exercises both downloaders without reaching the network.
    for tool in bash mkdir mktemp rm head tail wc chmod mv cat cp age od tr grep cmp find; do
        ln -s "$(command -v "$tool")" "$test_dir/install-tools/$tool" || return 1
    done
    ln -s "$test_dir/mock-gh/gh" "$test_dir/install-tools/gh" || return 1
    cp "$script" "$test_dir/shadow-bin/sealpost" || return 1
    cat > "$test_dir/install-tools/curl" <<'EOF'
#!/bin/sh
[ "$1" = -fsSL ] && [ "$3" = -o ] || exit 1
printf '%s\n' "$2" >> "$DOWNLOAD_LOG"
cp "$DOWNLOAD_SCRIPT" "$4"
EOF
    cat > "$test_dir/install-tools/wget" <<'EOF'
#!/bin/sh
[ "$1" = -q ] && [ "$2" = -O ] || exit 1
printf '%s\n' "$4" >> "$DOWNLOAD_LOG"
cp "$DOWNLOAD_SCRIPT" "$3"
EOF
    chmod +x "$test_dir/install-tools/curl" "$test_dir/install-tools/wget" || return 1
    PATH="$test_dir/shadow-bin:$test_dir/install-tools"
    export PATH PREFIX SEALPOST_IDENTITY SEALPOST_ORG SEALPOST_REF DOWNLOAD_SCRIPT DOWNLOAD_LOG
    /bin/sh ./install.sh > "$test_dir/install-output" 2> "$test_dir/install-error" &&
        grep -Fxq "Installed $PREFIX/bin/sealpost (sealpost 0.2.0)" "$test_dir/install-output" &&
        grep -Fq "OK: self, $test_dir/ed25519 opens secrets sent to you." "$test_dir/install-output" &&
        grep -Fq "on your PATH is $test_dir/shadow-bin/sealpost" "$test_dir/install-error" &&
        grep -Fxq 'https://raw.githubusercontent.com/truesysadmin/sealpost/v0.2.0/sealpost' "$DOWNLOAD_LOG" || return 1
    SEALPOST_IDENTITY="$test_dir/wrong" /bin/sh ./install.sh > "$test_dir/install-output" 2> "$test_dir/install-error" &&
        grep -q 'None matches the keys on GitHub' "$test_dir/install-output" &&
        grep -q 'Warning: install finished' "$test_dir/install-error" || return 1
    GH_TEST_AUTH_STATUS=1 /bin/sh ./install.sh > "$test_dir/install-output" 2> "$test_dir/install-error" &&
        ! grep -q 'OK:\|None matches' "$test_dir/install-output" || return 1
    # None of these damaged downloads may replace a previously working install.
    for fixture in short header tail syntax; do
        case "$fixture" in
            short) printf '#!/usr/bin/env bash\nesac\n' > "$test_dir/download" ;;
            header) { printf '#!/bin/sh\n'; cat "$script"; } > "$test_dir/download" ;;
            tail) { cat "$script"; printf '# truncated\n'; } > "$test_dir/download" ;;
            syntax) { printf '#!/usr/bin/env bash\nif then\n'; cat "$script"; } > "$test_dir/download" ;;
        esac
        if DOWNLOAD_SCRIPT="$test_dir/download" /bin/sh ./install.sh > "$test_dir/install-output" 2> "$test_dir/install-error"; then return 1; fi
        cmp -s "$script" "$PREFIX/bin/sealpost" &&
            grep -q 'Downloaded script is' "$test_dir/install-error" || return 1
        [ "$(find "$PREFIX/bin" -name '.sealpost.*' | wc -l)" -eq 0 ] || return 1
    done
    for fixture in '-bad' '../main' 'bad ref'; do
        if SEALPOST_REF="$fixture" /bin/sh ./install.sh > "$test_dir/install-output" 2> "$test_dir/install-error"; then return 1; fi
        grep -q 'invalid SEALPOST_REF' "$test_dir/install-error" || return 1
    done
    rm "$test_dir/install-tools/curl" || return 1
    : > "$DOWNLOAD_LOG"
    /bin/sh ./install.sh > "$test_dir/install-output" 2> "$test_dir/install-error" &&
        cmp -s "$script" "$PREFIX/bin/sealpost" &&
        grep -Fxq 'https://raw.githubusercontent.com/truesysadmin/sealpost/v0.2.0/sealpost' "$DOWNLOAD_LOG"
}
check 'installer validates downloads, checks keys, warns about PATH and supports wget' installer_check

unterminated_key_and_block() {
    printf '%s' "$(cat "$test_dir/ed25519.pub")" > "$test_dir/no-newline.pub"
    ./sealpost send --no-share -k "$test_dir/no-newline.pub" -p colleague < "$test_dir/plain" > "$test_dir/no-newline.armor" || return 1
    printf '%s' "$(cat "$test_dir/no-newline.armor")" | \
        ./sealpost recv -i "$test_dir/ed25519" -p > "$test_dir/result" &&
        cmp -s "$test_dir/plain" "$test_dir/result" || return 1
    if printf '%s\n' '-----BEGIN AGE ENCRYPTED FILE-----' incomplete | \
        ./sealpost recv -i "$test_dir/ed25519" -p > "$test_dir/rejected" 2> "$test_dir/error"; then return 1; fi
    [ ! -s "$test_dir/rejected" ]
}
check 'unterminated key and armor lines, incomplete block rejected' unterminated_key_and_block

# All gist operations use offline fixtures and record argv, never plaintext.
mkdir "$test_dir/gist-bin" "$test_dir/gists" "$test_dir/shared-files"
export GIST_TEST_DIR="$test_dir/gists"
cat > "$test_dir/gist-bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$GIST_TEST_DIR/log"
case "$*" in *--public*) exit 90 ;; esac
id=0123456789abcdef0123456789abcdef
case "$1 $2" in
    'gist create')
        [ "$*" = 'gist create --desc sealpost --filename secret.age -' ] || exit 91
        cat > "$GIST_TEST_DIR/$id"
        printf 'stdin\n' >> "$GIST_TEST_DIR/transport"
        printf 'https://gist.github.com/Alice-gh/%s\n' "$id" ;;
    'gist delete')
        [ "$4" = --yes ] || exit 92
        printf '%s\n' "$3" >> "$GIST_TEST_DIR/deleted" ;;
    'api --paginate')
        [ "$3 $4" = 'gists --jq' ] || exit 93
        jq -r "$5" "$GIST_TEST_DIR/metadata" ;;
    api\ gists/*)
        id=${2#gists/}
        [ -f "$GIST_TEST_DIR/$id" ] || exit 94
        case "$4" in
            .owner.login) printf 'Alice-gh\n' ;;
            '.files["secret.age"].truncated')
                if [ -e "$GIST_TEST_DIR/missing" ]; then printf 'null\n'
                elif [ -e "$GIST_TEST_DIR/truncated" ]; then printf 'true\n'
                else printf 'false\n'; fi ;;
            '.files["secret.age"].content') cat "$GIST_TEST_DIR/$id" ;;
            '.files["secret.age"].raw_url') printf 'https://fixture.invalid/%s\n' "$id" ;;
            *) exit 95 ;;
        esac ;;
    *) exit 96 ;;
esac
EOF
cat > "$test_dir/gist-bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[ "$1 $2 $3" = '-fsSL --max-filesize 8388608' ] || exit 1
printf '%s\n' "$*" >> "$GIST_TEST_DIR/curl-log"
cat "$GIST_TEST_DIR/${4##*/}"
EOF
chmod +x "$test_dir/gist-bin/gh" "$test_dir/gist-bin/curl"

cat > "$GIST_TEST_DIR/metadata" <<'EOF'
[
  {"id":"0123456789abcdef0123456789abcdef","description":"sealpost","created_at":"2000-01-01T00:00:00Z"},
  {"id":"fedcba9876543210fedcba9876543210","description":"sealpost","created_at":"2999-01-01T00:00:00Z"},
  {"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","description":"another gist","created_at":"2000-01-01T00:00:00Z"}
]
EOF

gist_test_path="$test_dir/gist-bin:$PATH"

gist_text_round_trip() (
    local PATH="$gist_test_path" url
    export PATH
    cd "$test_dir/shared-files" || return 1
    printf 'sealpost-file x\ntext with trailing newlines\n\n' > "$test_dir/gist-plain"
    "$script" send -k "$test_dir/ed25519.pub" -p colleague < "$test_dir/gist-plain" > "$test_dir/url" || return 1
    url=$(cat "$test_dir/url")
    [ "$url" = https://gist.github.com/Alice-gh/0123456789abcdef0123456789abcdef ] || return 1
    "$script" recv "$url" -i "$test_dir/ed25519" -p > "$test_dir/result" 2> "$test_dir/gist-error" &&
        cmp -s "$test_dir/gist-plain" "$test_dir/result" &&
        grep -qx 'From Alice-gh' "$test_dir/gist-error" &&
        [ "$(cat "$GIST_TEST_DIR/transport")" = stdin ] && no_output_temps || return 1
    printf 'friend alice-gh Friend\n' > "$test_dir/gist-users"
    SEALPOST_USERS="$test_dir/gist-users" "$script" recv -i "$test_dir/ed25519" -p 0123456789abcdef0123456789abcdef         > "$test_dir/result" 2> "$test_dir/gist-error" &&
        grep -qx 'From Alice-gh (friend)' "$test_dir/gist-error" || return 1
    touch "$GIST_TEST_DIR/truncated"
    "$script" recv -i "$test_dir/ed25519" -p https://gist.github.com/0123456789abcdef0123456789abcdef > "$test_dir/result" &&
        cmp -s "$test_dir/gist-plain" "$test_dir/result" &&
        [ -s "$GIST_TEST_DIR/curl-log" ] && no_output_temps || return 1
    rm "$GIST_TEST_DIR/truncated"
    "$script" recv -i "$test_dir/ed25519" -o text-output "$url" &&
        cmp -s "$test_dir/gist-plain" text-output && private_mode text-output || return 1
    "$script" recv -i "$test_dir/ed25519" --force -o text-output "$url" &&
        cmp -s "$test_dir/gist-plain" text-output && private_mode text-output || return 1
    [ ! -e x ] || return 1
    if "$script" recv -i "$test_dir/wrong" -p "$url" > "$test_dir/rejected" 2> "$test_dir/error"; then return 1; fi
    [ ! -s "$test_dir/rejected" ] && no_output_temps || return 1
    touch "$GIST_TEST_DIR/missing"
    if "$script" recv -i "$test_dir/ed25519" -p "$url" > "$test_dir/rejected" 2> "$test_dir/error"; then return 1; fi
    rm "$GIST_TEST_DIR/missing"
    [ ! -s "$test_dir/rejected" ] && no_output_temps
)
check 'gist text, exact bytes, owner alias, truncated download and cleanup' gist_text_round_trip

share_clipboard_fallback() (
    local PATH="$gist_test_path" clipboard_test_mode share_test_mode
    local url=https://gist.github.com/Alice-gh/0123456789abcdef0123456789abcdef
    export PATH
    # Exercise the real share function while controlling terminal/tool detection.
    # shellcheck source=sealpost
    source "$script" --help > /dev/null
    # shellcheck disable=SC2317,SC2329 # Called by the sourced share function.
    function [ { if test "$#" -eq 3 && test "$1" = -t; then test "${share_test_mode-}" != redirected; return; fi; builtin [ "$@"; }
    # shellcheck disable=SC2317,SC2329
    command() {
        case "$*" in
            '-v pbcopy'|'-v pbpaste') test "$clipboard_test_mode" != missing ;;
            '-v wl-copy'|'-v wl-paste'|'-v xclip') return 1 ;;
            *) builtin command "$@" ;;
        esac
    }
    # shellcheck disable=SC2317,SC2329
    pbcopy() { cat > "$test_dir/copied-url"; test "$clipboard_test_mode" = working; }
    # shellcheck disable=SC2030 # Auto-burn is enabled only in this test subshell.
    local armored=fixture print_output=0 SEALPOST_AUTOBURN=1d
    local recipients=(colleague)
    for share_test_mode in missing failing working print redirected; do
        clipboard_test_mode=$share_test_mode
        print_output=0
        if [ "$share_test_mode" = print ]; then clipboard_test_mode=working; print_output=1; fi
        rm -f "$test_dir/copied-url"
        : > "$GIST_TEST_DIR/deleted"
        share_ciphertext > "$test_dir/fallback-url" 2> "$test_dir/fallback-error" || return 1
        if [ "$share_test_mode" = working ]; then
            [ ! -s "$test_dir/fallback-url" ] &&
                [ "$(cat "$test_dir/copied-url")" = "sealpost recv $url" ] || return 1
            printf 'Secret gist for colleague. Copied, paste it to the recipient:\n' > "$test_dir/expected-share"
        else
            [ "$(cat "$test_dir/fallback-url")" = "$url" ] || return 1
            if [ "$share_test_mode" = print ] || [ "$share_test_mode" = redirected ]; then
                [ ! -e "$test_dir/copied-url" ] || return 1
            fi
            printf 'Secret gist for colleague. Send them:\n' > "$test_dir/expected-share"
        fi
        printf '  sealpost recv %s\nDelete it later: sealpost burn %s\n' "$url" "$url" >> "$test_dir/expected-share"
        cmp -s "$test_dir/expected-share" "$test_dir/fallback-error" || return 1
        wait
        grep -qx 0123456789abcdef0123456789abcdef "$GIST_TEST_DIR/deleted" || return 1
    done
    rm -f "$GIST_TEST_DIR/deleted"
)
check 'share copies recv command, preserves URL stdout with -p or fallback, and auto-burns' share_clipboard_fallback

clipboard_gist_recv() (
    local PATH="$gist_test_path" text
    local url=https://gist.github.com/Alice-gh/0123456789abcdef0123456789abcdef
    export PATH
    cd "$test_dir/shared-files" || return 1
    "$script" send -k "$test_dir/ed25519.pub" -p colleague < "$test_dir/gist-plain" > "$test_dir/url" || return 1
    "$script" send --no-share -k "$test_dir/ed25519.pub" -p colleague < "$test_dir/gist-plain" > "$test_dir/clipboard-armor" || return 1
    # shellcheck source=sealpost
    source "$script" --help > /dev/null
    # Pretend stdin is a terminal; plaintext still goes to stdout with -p.
    # shellcheck disable=SC2317,SC2329
    function [ {
        if test "$#" -eq 3 && test "$1" = -t; then return 0; fi
        if test "$#" -eq 4 && test "$1" = '!' && test "$2" = -t; then return 1; fi
        builtin [ "$@"
    }
    # shellcheck disable=SC2317,SC2329
    pbpaste() { cat "$test_dir/clipboard-input"; }
    for text in "sealpost recv $url" "A secret: <$url>" "Link: <$url|secret>" \
        "Please run: \`sealpost recv $url\`" "$url https://gist.github.com/Other/aaaaaaaaaaaaaaaaaaaa" \
        "Here it is: $url." "Open $url, then burn it!"; do
        printf '%s\n' "$text" > "$test_dir/clipboard-input"
        recv_secret -i "$test_dir/ed25519" -p > "$test_dir/result" 2> "$test_dir/gist-error" &&
            cmp -s "$test_dir/gist-plain" "$test_dir/result" &&
            grep -qx 'From Alice-gh' "$test_dir/gist-error" && no_output_temps || return 1
    done
    cp "$test_dir/clipboard-armor" "$test_dir/clipboard-input"
    recv_secret -i "$test_dir/ed25519" -p > "$test_dir/result" &&
        cmp -s "$test_dir/gist-plain" "$test_dir/result" || return 1
    for text in "${url}z" 'https://gist.github.com/Alice-gh/abc' 'https://gist.github.com/-bad/0123456789abcdef0123456789abcdef'; do
        printf '%s\n' "$text" > "$test_dir/clipboard-input"
        if (recv_secret -i "$test_dir/ed25519" -p) > "$test_dir/rejected" 2> "$test_dir/error"; then return 1; fi
        [ ! -s "$test_dir/rejected" ] && grep -q 'Invalid gist URL or ID' "$test_dir/error" || return 1
    done
)
check 'clipboard recv accepts commands and chat links, keeps armor and validates first URL' clipboard_gist_recv

gist_file_round_trip() (
    local PATH="$gist_test_path" id=0123456789abcdef0123456789abcdef
    export PATH
    cd "$test_dir/shared-files" || return 1
    "$script" send --share -k "$test_dir/ed25519.pub" -f "$test_dir/source/random.bin" colleague > "$test_dir/url" &&
        ! grep -Fq random.bin "$GIST_TEST_DIR/$id" &&
        "$script" recv -i "$test_dir/ed25519" "$id" &&
        cmp -s "$test_dir/source/random.bin" random.bin && private_mode random.bin || return 1
    if "$script" recv -i "$test_dir/ed25519" "$id" 2> "$test_dir/error"; then return 1; fi
    "$script" recv -i "$test_dir/ed25519" --force "$id" && private_mode random.bin || return 1
    "$script" recv -i "$test_dir/ed25519" -o 'chosen name' "$id" &&
        cmp -s "$test_dir/source/random.bin" 'chosen name' && private_mode 'chosen name' || return 1
    local out
    mkdir gist-output-dir && ln -s gist-output-dir gist-output-link || return 1
    for out in "$PWD/gist-output-dir" "$PWD/gist-output-link"; do
        if "$script" recv -i "$test_dir/ed25519" --force -o "$out" "$id" 2> "$test_dir/error"; then return 1; fi
        grep -Fxq "sealpost: Output is a directory: $out" "$test_dir/error" &&
            [ -z "$(ls -A gist-output-dir)" ] && no_output_temps || return 1
    done
    # An existing file with the same spelling as an ID takes precedence.
    cp "$GIST_TEST_DIR/$id" "$id"
    "$script" recv -i "$test_dir/ed25519" -p "$id" > "$test_dir/local-result" 2> "$test_dir/local-error" &&
        ! grep -q '^From ' "$test_dir/local-error" && no_output_temps
)
check 'gist binary 100 KB, encrypted name, permissions, overwrite and local precedence' gist_file_round_trip

gist_invalid_headers() (
    local PATH="$gist_test_path" name id=0123456789abcdef0123456789abcdef
    export PATH
    mkdir "$test_dir/bad-headers"
    cd "$test_dir/bad-headers" || return 1
    for name in '../x' '' . .. 'a/b' $'bad\rname'; do
        { printf 'sealpost-file %s\n' "$name"; printf payload; } |
            age -a -R "$test_dir/ed25519.pub" > "$GIST_TEST_DIR/$id" 2> "$test_dir/error" || return 1
        if "$script" recv -i "$test_dir/ed25519" "$id" 2> "$test_dir/error"; then return 1; fi
        no_output_temps || return 1
        [ ! -e "$test_dir/x" ] && [ -z "$(ls -A)" ] || return 1
    done
)
check 'invalid encrypted filenames rejected without leftover files' gist_invalid_headers

gist_send_limits() (
    local PATH="$gist_test_path" name
    export PATH
    if "$script" send -f "$test_dir/plain" -o "$test_dir/invalid" -k "$test_dir/ed25519.pub" colleague < /dev/null 2> "$test_dir/error"; then return 1; fi
    grep -q -- 'require --no-share' "$test_dir/error" || return 1
    if "$script" send --share --force -k "$test_dir/ed25519.pub" colleague < "$test_dir/plain" 2> "$test_dir/error"; then return 1; fi
    dd if=/dev/zero of="$test_dir/large" bs=1048576 count=6 2>/dev/null || return 1
    if "$script" send --share -f "$test_dir/large" -k "$test_dir/ed25519.pub" colleague 2> "$test_dir/error"; then return 1; fi
    grep -q 'too large for a gist; use send --no-share -f' "$test_dir/error" || return 1
    for name in $'bad\nname' $'bad\rname'; do
        printf data > "$test_dir/source/$name"
        if "$script" send --share -f "$test_dir/source/$name" -k "$test_dir/ed25519.pub" colleague 2> "$test_dir/error"; then return 1; fi
    done
)
check 'share rejects incompatible options, large files and invalid basenames' gist_send_limits

gist_burn() (
    local PATH="$gist_test_path"
    export PATH
    "$script" burn https://gist.github.com/Alice-gh/0123456789abcdef0123456789abcdef \
        0123456789abcdef0123456789abcdef 2> "$test_dir/burn-message" || return 1
    grep -qx 'Deleted 1 gist(s).' "$test_dir/burn-message" || return 1
    printf '%s\n' 0123456789abcdef0123456789abcdef > "$test_dir/expected-deleted"
    cmp -s "$test_dir/expected-deleted" "$GIST_TEST_DIR/deleted" || return 1
    : > "$GIST_TEST_DIR/deleted"
    "$script" burn --all || return 1
    printf '%s\n' 0123456789abcdef0123456789abcdef fedcba9876543210fedcba9876543210 > "$test_dir/expected-deleted"
    cmp -s "$test_dir/expected-deleted" "$GIST_TEST_DIR/deleted" || return 1
    if "$script" burn 2> "$test_dir/error"; then return 1; fi
    if "$script" burn 0123456789abcdef0123456789abcdef https://example.com/0123456789abcdef0123456789abcdef 2> "$test_dir/error"; then return 1; fi
    cmp -s "$test_dir/expected-deleted" "$GIST_TEST_DIR/deleted" && ! grep -q -- --public "$GIST_TEST_DIR/log"
)
check 'burn URLs and --all delete only requested IDs, no public gist creation' gist_burn

shared_dash_file() (
    local PATH="$gist_test_path" id=0123456789abcdef0123456789abcdef
    export PATH
    mkdir "$test_dir/dash-file"
    cd "$test_dir/dash-file" || return 1
    printf 'file contents\n' > ./-
    printf 'ignored stdin\n' | "$script" send --share -f - -k "$test_dir/ed25519.pub" colleague > "$test_dir/url" &&
        "$script" recv -i "$test_dir/ed25519" -o recovered "$id" &&
        cmp -s ./- recovered && no_output_temps
)
check 'shared file named dash reads file rather than stdin' shared_dash_file

unknown_shared_payload() (
    local PATH="$gist_test_path" id=0123456789abcdef0123456789abcdef
    export PATH
    printf 'unrecognized payload\n' | age -a -R "$test_dir/ed25519.pub" > "$GIST_TEST_DIR/$id" 2> "$test_dir/error" || return 1
    mkdir "$test_dir/unknown-payload"
    cd "$test_dir/unknown-payload" || return 1
    if "$script" recv -i "$test_dir/ed25519" -p "$id" > "$test_dir/rejected" 2> "$test_dir/error"; then return 1; fi
    grep -q 'Unknown shared payload' "$test_dir/error" && [ ! -s "$test_dir/rejected" ] && no_output_temps
)
check 'unknown shared payload rejected' unknown_shared_payload

burn_older_than() (
    local PATH="$gist_test_path" duration
    export PATH
    for duration in 1d 12h 30m; do
        : > "$GIST_TEST_DIR/deleted"
        "$script" burn --older-than "$duration" 2> "$test_dir/burn-message" || return 1
        printf '%s\n' 0123456789abcdef0123456789abcdef > "$test_dir/expected-deleted"
        cmp -s "$test_dir/expected-deleted" "$GIST_TEST_DIR/deleted" &&
            grep -qx "Deleted 1 gist(s) older than $duration." "$test_dir/burn-message" || return 1
    done
    for duration in 0d 1w x -1d 1.5d; do
        if "$script" burn --older-than "$duration" 2> "$test_dir/error"; then return 1; fi
    done
    if "$script" burn --older-than 1d --all 2> "$test_dir/error"; then return 1; fi
    if "$script" burn --older-than 1d 0123456789abcdef0123456789abcdef 2> "$test_dir/error"; then return 1; fi
    cmp -s "$test_dir/expected-deleted" "$GIST_TEST_DIR/deleted" || return 1
    printf '[]\n' > "$GIST_TEST_DIR/metadata"
    : > "$GIST_TEST_DIR/deleted"
    "$script" burn --older-than 1d 2> "$test_dir/burn-message" &&
        grep -qx 'Deleted 0 gist(s) older than 1d.' "$test_dir/burn-message" &&
        [ ! -s "$GIST_TEST_DIR/deleted" ]
)
check 'burn duration filters creation age and description, validates options and handles zero' burn_older_than

[ "$failures" -eq 0 ]
