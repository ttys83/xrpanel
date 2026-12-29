#!/bin/sh
# Offline build/sign step. Never create a production private key here.
set -eu
umask 077
[ "$#" -eq 2 ] || { echo 'Usage: build-agent-release.sh NEW_OUTPUT_DIR SIGNING_KEY_FILE' >&2;exit 2; }
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd); key=$(realpath "$2");[ -f "$key" ] && [ ! -L "$2" ] || exit 1
case "$(stat -c %a "$key")" in 400|600) :;;*)echo 'Signing key must be 0400 or 0600.' >&2;exit 1;;esac
version=$(cd "$root" && node -p "require('./package.json').version")
printf %s "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || exit 1
[ ! -e "$1" ] || { echo 'Use a new empty output path.' >&2;exit 1; }
mkdir -p "$1";out=$(CDPATH= cd -- "$1" && pwd)
pub=$(openssl pkey -in "$key" -pubout -outform DER | base64 -w0)
[ "$(printf %s "$pub" | wc -c)" = 60 ] && openssl pkey -in "$key" -pubout -text_pub -noout | grep -q '^ED25519 Public-Key:' || { echo 'An Ed25519 signing key is required.' >&2;exit 1; }
awk -v v="$version" -v k="$pub" '/^# XR_SIGNED_RELEASE_CONSTANTS$/{print "readonly rel_version=\047" v "\047\nreadonly rel_pub=\047" k "\047";next}{print}' "$root/deploy/install-agent.sh" > "$out/install-agent.sh"
chmod 0755 "$out/install-agent.sh"
cp "$root/deploy/xrpanel-agent.service" "$out/"
cp "$root/docs/agent-release.md" "$out/INSTALL-ru.md"
for arch in amd64 arm64; do (cd "$root/agent" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -buildvcs=false -trimpath -ldflags "-s -w -buildid= -X main.version=$version" -o "$out/xrpanel-agent-linux-$arch" .);done
(cd "$out" && { printf '# xrpanel-agent v%s\n' "$version";sha256sum INSTALL-ru.md install-agent.sh xrpanel-agent-linux-amd64 xrpanel-agent-linux-arm64 xrpanel-agent.service; } > SHA256SUMS)
openssl pkeyutl -sign -inkey "$key" -rawin -in "$out/SHA256SUMS" -out "$out/SHA256SUMS.sig"
printf %s "$pub" | base64 -d | openssl pkey -pubin -inform DER -pubout > "$out/signer-public.pem"
chmod 0644 "$out/SHA256SUMS" "$out/SHA256SUMS.sig" "$out/signer-public.pem" "$out/xrpanel-agent.service" "$out/INSTALL-ru.md"
sh "$out/install-agent.sh" --verify-only --bundle-dir "$out"
printf 'Trusted bootstrap pin for the protected Worker setting:\n';sha256sum "$out/install-agent.sh"
