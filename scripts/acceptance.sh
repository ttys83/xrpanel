#!/bin/sh
# Linux amd64 CI, local-only test services. Xray/geodata downloads are pinned, never production VPS.
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
d=$(mktemp -d);trap 'rm -rf -- "$d"' EXIT
cd "$root"
curl --proto '=https' --proto-redir '=https' --retry 2 -fsSL https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip -o "$d/xray.zip"
printf '%s  %s\n' b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 "$d/xray.zip" | sha256sum -c -
unzip -q "$d/xray.zip" xray -d "$d";chmod 755 "$d/xray"
mkdir "$d/modern"
curl --proto '=https' --proto-redir '=https' --retry 2 -fsSL https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip -o "$d/modern/xray.zip"
printf '%s  %s\n' 70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e "$d/modern/xray.zip" | sha256sum -c -
unzip -q "$d/modern/xray.zip" xray -d "$d/modern";chmod 755 "$d/modern/xray"
export XRPANEL_TEST_XRAY_MODERN="$d/modern/xray"

mkdir "$d/geo"
for asset in geoip geosite;do
 u=$(node -p "require('./src/geodata.json')['$asset'].url");h=$(node -p "require('./src/geodata.json')['$asset'].sha256")
 curl --proto '=https' --proto-redir '=https' --retry 2 -fsSL "$u" -o "$d/geo/$asset.dat"
 printf '%s  %s\n' "$h" "$d/geo/$asset.dat" | sha256sum -c -
done
(cd agent && CGO_ENABLED=0 go build -trimpath -o "$d/agent" .)
export XRPANEL_TEST_AGENT="$d/agent" XRPANEL_TEST_XRAY="$d/xray" XRPANEL_TEST_GEODATA="$d/geo" XRPANEL_TEST_WORKER_ROOT="$root" XRAY_TEST_BIN="$d/modern/xray"
if command -v nginx >/dev/null 2>&1 && [ "$(printf '%s
' 1.26.3 "$(nginx -v 2>&1 | sed 's@.*nginx/@@')" | sort -V | head -n1)" = 1.26.3 ];then
 export XRAY_TEST_NGINX="$(command -v nginx)"
else
 # Pinned Debian 13 Nginx fixture, extraction only; never install/modify the runner service.
 curl --proto '=https' --proto-redir '=https' --retry 2 -fsSL 'https://deb.debian.org/debian/pool/main/n/nginx/nginx_1.26.3-3+deb13u10_amd64.deb' -o "$d/nginx.deb"
 printf '%s  %s
' 222f1f296cb91a67323fdca0e37c4f34a7be78d14de043f15b2f76acdd8750a9 "$d/nginx.deb" | sha256sum -c -
 dpkg-deb -x "$d/nginx.deb" "$d/nginx"
 export XRAY_TEST_NGINX="$d/nginx/usr/sbin/nginx"
 "$XRAY_TEST_NGINX" -v
fi
npm run check
(cd agent && go vet ./... && go test -count=1 -race ./...)
npm test
sh tests/installer.test.sh
sh tests/vps-install.test.sh
