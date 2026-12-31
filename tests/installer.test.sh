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
# Test the future pipeline in a disposable copy. The published v1.2.1
# remains immutable and cannot be rebuilt by the new packaging command.
source="$d/future-source";mkdir "$source"
cp -R "$here/agent" "$here/scripts" "$here/deploy" "$here/docs" "$source/"
cp "$here/package.json" "$source/"
builder="$source/scripts/build-agent-release.sh"
printf '%s\n' '{"version":"1.2.1","tag":"v1.2.1"}' > "$source/agent/release.json"
if "$builder" "$d/reject-legacy" "$d/key" >/dev/null 2>&1;then echo accepted_legacy_rebuild;exit 1;fi
test ! -e "$d/reject-legacy"
printf '%s\n' '{"version":"9.2.3","tag":"agent-v9.2.4"}' > "$source/agent/release.json"
if "$builder" "$d/reject-mismatched" "$d/key" >/dev/null 2>&1;then echo accepted_mismatched_metadata;exit 1;fi
test ! -e "$d/reject-mismatched"
printf '%s\n' '{"version":"9.2.3","tag":"agent-v9.2.3"}' > "$source/agent/release.json"
test "$(node "$source/scripts/agent-release-meta.mjs" --require-tag agent-v9.2.3)" = '9.2.3 agent-v9.2.3'
for invalid_tag in v9.2.3 agent-v9.2.4 v1.2.1;do
  if node "$source/scripts/agent-release-meta.mjs" --require-tag "$invalid_tag" >/dev/null 2>&1;then echo accepted_wrong_tag;exit 1;fi
done
for invalid in p384 explicit rsa ed25519 multiple_pem;do
  if "$builder" "$d/reject-$invalid" "$d/$invalid" >/dev/null 2>&1;then echo "accepted_$invalid";exit 1;fi
  test ! -e "$d/reject-$invalid"
done
"$builder" "$d/release" "$d/key"
r=$d/release
verify(){ sh "$r/install-agent.sh" --verify-only --bundle-dir "$r" >/dev/null 2>&1; }
reject(){ if verify;then echo "accepted_$1";exit 1;fi; }
verify
test -x "$r/install-vps.sh"
cp "$r/install-vps.sh" "$d/vps-script"; printf x >> "$r/install-vps.sh"
reject bad_vps_script
cp "$d/vps-script" "$r/install-vps.sh"
test "$(head -n 1 "$r/SHA256SUMS")" = '# xrpanel-agent version=9.2.3 tag=agent-v9.2.3'
grep -Fx "readonly rel_version='9.2.3'" "$r/install-agent.sh"
grep -Fx "readonly rel_tag='agent-v9.2.3'" "$r/install-agent.sh"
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
# A valid signature alone cannot authorize a different version or tag.
for wrong in '# xrpanel-agent v9.2.3' '# xrpanel-agent version=9.2.4 tag=agent-v9.2.3' '# xrpanel-agent version=9.2.3 tag=agent-v9.2.4';do
  { printf '%s\n' "$wrong";tail -n +2 "$d/sums"; } > "$r/SHA256SUMS"
  openssl dgst -sha256 -sign "$d/key" -out "$r/SHA256SUMS.sig" "$r/SHA256SUMS"
  reject wrong_signed_release_identity
done
cp "$d/sums" "$r/SHA256SUMS";cp "$d/sig" "$r/SHA256SUMS.sig"
# The pinned installer must also reject the wrong SPKI algorithm/curve/encoding.
cp "$r/install-agent.sh" "$d/installer"
for invalid_tag in v9.2.3 agent-v9.2.4;do
  sed "s@^readonly rel_tag=.*@readonly rel_tag='$invalid_tag'@" "$d/installer" > "$r/install-agent.sh"
  reject embedded_wrong_tag
done
cp "$d/installer" "$r/install-agent.sh"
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
test "$("$r/xrpanel-agent-linux-$host" version)" = 'xrpanel-agent 9.2.3'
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
echo 'PASS independent future agent version/tag, legacy rebuild rejection, named P-256/SHA-256 signed release amd64/arm64; malformed keys, corrupt signatures/assets, incorrect signer, staging and failed-update rollback, state/env unchanged.'
