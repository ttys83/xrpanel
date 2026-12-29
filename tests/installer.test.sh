#!/bin/sh
# Check downloaded-bytes trust and exercise the real file transaction with a fake systemd adapter.
set -eu
umask 077
here=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
d=$(mktemp -d); trap 'rm -rf -- "$d"' EXIT
# Generate a disposable signer using the same command supported by macOS LibreSSL.
# The build must accept only a named P-256 private key; reject before any build.
openssl ecparam -name prime256v1 -genkey -noout > "$d/key"
openssl ecparam -name prime256v1 -genkey -noout > "$d/wrong"
openssl ecparam -name secp384r1 -genkey -noout > "$d/p384"
openssl ecparam -name prime256v1 -param_enc explicit -genkey -noout > "$d/explicit"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$d/rsa" >/dev/null 2>&1
openssl genpkey -algorithm ED25519 -out "$d/ed25519"
cat "$d/key" "$d/wrong" > "$d/multiple_pem"
for invalid in p384 explicit rsa ed25519 multiple_pem;do
  if "$here/scripts/build-agent-release.sh" "$d/reject-$invalid" "$d/$invalid" >/dev/null 2>&1;then echo "accepted_$invalid";exit 1;fi
  test ! -e "$d/reject-$invalid"
done
"$here/scripts/build-agent-release.sh" "$d/release" "$d/key"
r=$d/release
verify(){ sh "$r/install-agent.sh" --verify-only --bundle-dir "$r" >/dev/null 2>&1; }
reject(){ if verify;then echo "accepted_$1";exit 1;fi; }
verify
test -x "$r/xrpanel-agent-linux-amd64"; test -s "$r/xrpanel-agent-linux-arm64"; test -s "$r/SHA256SUMS.sig"
test "$(od -An -tu1 -j18 -N2 "$r/xrpanel-agent-linux-amd64" | awk '{$1=$1;print}')" = "62 0"
test "$(od -An -tu1 -j18 -N2 "$r/xrpanel-agent-linux-arm64" | awk '{$1=$1;print}')" = "183 0"
openssl pkey -in "$d/key" -pubout > "$d/owner.pem"
cmp "$d/owner.pem" "$r/signer-public.pem"
openssl dgst -sha256 -verify "$d/owner.pem" -signature "$r/SHA256SUMS.sig" "$r/SHA256SUMS"
(cd "$r" && sha256sum -c SHA256SUMS)
cp "$r/xrpanel-agent.service" "$d/unit"; printf '\nmodified\n' >> "$r/xrpanel-agent.service"
reject bad_unit
cp "$d/unit" "$r/xrpanel-agent.service"
case "$(uname -m)" in x86_64|amd64) host=amd64;;aarch64|arm64)host=arm64;;*)exit 1;;esac
cp "$r/xrpanel-agent-linux-$host" "$d/bin"; printf 'x' >> "$r/xrpanel-agent-linux-$host"
reject bad_binary
cp "$d/bin" "$r/xrpanel-agent-linux-$host"
cp "$r/SHA256SUMS" "$d/sums"; printf 'x' >> "$r/SHA256SUMS"
reject bad_manifest
cp "$d/sums" "$r/SHA256SUMS"
cp "$r/SHA256SUMS.sig" "$d/sig"
printf 'x' >> "$r/SHA256SUMS.sig"
reject trailing_signature
openssl dgst -sha256 -sign "$d/wrong" -out "$r/SHA256SUMS.sig" "$r/SHA256SUMS"
reject other_signer
cp "$d/sig" "$r/SHA256SUMS.sig"
# The pinned installer must also reject the wrong SPKI algorithm/curve/encoding.
cp "$r/install-agent.sh" "$d/installer"
for invalid in p384 explicit rsa ed25519;do
  pub=$(openssl pkey -in "$d/$invalid" -pubout -outform DER | base64 -w0)
  sed "s@^readonly rel_pub=.*@readonly rel_pub='$pub'@" "$d/installer" > "$r/install-agent.sh"
  reject "embedded_$invalid"
done
openssl pkey -in "$d/key" -pubout -outform DER > "$d/pub.der";printf 'x' >> "$d/pub.der"
pub=$(base64 -w0 "$d/pub.der")
sed "s@^readonly rel_pub=.*@readonly rel_pub='$pub'@" "$d/installer" > "$r/install-agent.sh"
reject trailing_der
cp "$d/installer" "$r/install-agent.sh"
verify
# The older source template cannot bootstrap without a release trust pin.
if sh "$here/deploy/install-agent.sh" --verify-only --bundle-dir "$r" >/dev/null 2>&1;then echo accepted_unsigned_template;exit 1;fi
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
echo 'PASS named P-256/SHA-256 signed release amd64/arm64; malformed keys, corrupt signatures/assets, incorrect signer, staging and failed-update rollback, state/env unchanged.'
