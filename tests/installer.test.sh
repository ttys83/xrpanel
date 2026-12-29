#!/bin/sh
# Check downloaded-bytes trust and exercise the real file transaction with a fake systemd adapter.
set -eu
umask 077
here=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
d=$(mktemp -d); trap 'rm -rf -- "$d"' EXIT
openssl genpkey -algorithm ED25519 -out "$d/key" >/dev/null 2>&1
"$here/scripts/build-agent-release.sh" "$d/release" "$d/key"
r=$d/release
sh "$r/install-agent.sh" --verify-only --bundle-dir "$r" >/dev/null
test -x "$r/xrpanel-agent-linux-amd64"; test -s "$r/xrpanel-agent-linux-arm64"; test -s "$r/SHA256SUMS.sig"
cp "$r/xrpanel-agent.service" "$d/unit"; printf '\\nmodified\\n' >> "$r/xrpanel-agent.service"
if sh "$r/install-agent.sh" --verify-only --bundle-dir "$r" >/dev/null 2>&1;then echo accepted_bad_unit; exit 1;fi
cp "$d/unit" "$r/xrpanel-agent.service"
cp "$r/SHA256SUMS" "$d/sums"; printf 'x' >> "$r/SHA256SUMS"
if sh "$r/install-agent.sh" --verify-only --bundle-dir "$r" >/dev/null 2>&1;then echo accepted_bad_signature;exit 1;fi
cp "$d/sums" "$r/SHA256SUMS"
openssl genpkey -algorithm ED25519 -out "$d/wrong"
openssl pkeyutl -sign -inkey "$d/wrong" -rawin -in "$r/SHA256SUMS" -out "$r/SHA256SUMS.sig"
if sh "$r/install-agent.sh" --verify-only --bundle-dir "$r" >/dev/null 2>&1;then echo accepted_other_signer;exit 1;fi
sed '/^main "\$@"$/d' "$r/install-agent.sh" > "$d/lib"
ROOT=$d/root; export ROOT
mkdir -p "$ROOT/usr/local/bin" "$ROOT/etc/systemd/system" "$ROOT/etc/xrpanel" "$ROOT/var/lib/xrpanel"
printf old-binary > "$ROOT/usr/local/bin/xrpanel-agent";printf old-unit > "$ROOT/etc/systemd/system/xrpanel-agent.service"
printf synthetic-sentinel > "$ROOT/etc/xrpanel/agent.env";chmod 600 "$ROOT/etc/xrpanel/agent.env"
printf cached > "$ROOT/var/lib/xrpanel/state.json"
cat > "$d/txn" <<'TXN'
set -eu
. "$LIB"
base=$ROOT
dwork=$TMPW
mkdir -p "$dwork"
sc(){ case "$1" in is-active|is-enabled) return 0;; daemon-reload|enable|disable|stop|restart) printf '%s\n' "$*" >>"$ROOT/system-events"; return 0;; *)return 1;;esac; }
post_check(){ [ "$MODE" = success ]; }
apply_release "$REL/xrpanel-agent-linux-amd64" "$REL/xrpanel-agent.service"
TXN
if LIB="$d/lib" TMPW="$d/tx1" REL="$r" MODE=fail sh "$d/txn" >/dev/null 2>&1;then echo missed_restart_failure;exit 1;fi
test "$(cat "$ROOT/usr/local/bin/xrpanel-agent")" = old-binary;test "$(cat "$ROOT/etc/systemd/system/xrpanel-agent.service")" = old-unit
LIB="$d/lib" TMPW="$d/tx2" REL="$r" MODE=success sh "$d/txn"
cmp "$ROOT/usr/local/bin/xrpanel-agent" "$r/xrpanel-agent-linux-amd64";cmp "$ROOT/etc/systemd/system/xrpanel-agent.service" "$r/xrpanel-agent.service"
test "$(cat "$ROOT/var/lib/xrpanel/state.json")" = cached;test "$(cat "$ROOT/etc/xrpanel/agent.env")" = synthetic-sentinel
test "$(stat -c %a "$ROOT/etc/xrpanel/agent.env")" = 600
if grep -E 'xray\.service|nginx|nft|sshd' "$ROOT/system-events";then exit 1;fi
echo 'PASS signed release amd64/arm64; corruption, incorrect signer, successful staging and failed-update rollback, state/env unchanged.'
