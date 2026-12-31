#!/bin/sh
# Read-only tests: render standard files into a disposable directory and lint with a real Xray.
set -eu
here=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
q=$(mktemp -d);trap 'rm -rf "$q"' EXIT
umask 077
printf '%s\n' abcdef0123456789abcdef0123456789abcdef0123456789 > "$q/secret"
mkdir "$q/output"
sh "$here/deploy/install-vps.sh" render vpn.example.com "$q/output" "$q/secret"
test -f "$q/output/xray.json";test -f "$q/output/nginx-http.conf";test -f "$q/output/nginx-tls.conf"
python3 - "$q/output" <<'PY'
import json,sys,pathlib
root=pathlib.Path(sys.argv[1]);x=json.loads((root/'xray.json').read_text());i=x['inbounds'][0]
assert i['listen']=='127.0.0.1' and i['port']==20000 and i['protocol']=='vless'
assert i['streamSettings']['network']=='xhttp' and i['streamSettings']['xhttpSettings']['mode']=='packet-up'
assert i['settings']['clients']==[]
assert x['api']['listen']=='127.0.0.1:10085' and set(x['api']['services'])=={'HandlerService','StatsService'}
assert x['policy']['levels']['0']['statsUserUplink'] and x['policy']['levels']['0']['statsUserDownlink']
assert 'stats' in x
path=i['streamSettings']['xhttpSettings']['path'];ng=(root/'nginx-tls.conf').read_text()
assert 'location '+path in ng and 'proxy_pass http://127.0.0.1:20000' in ng
assert 'proxy_request_buffering off' in ng and 'proxy_buffering off' in ng
assert 'access_log off' in ng and 'ssl_certificate /etc/letsencrypt/live/vpn.example.com/fullchain.pem' in ng
assert 'location ^~ /.well-known/acme-challenge/' in (root/'nginx-http.conf').read_text()
PY
if sh "$here/deploy/install-vps.sh" render 'evil;include' "$q/output" "$q/secret" >/dev/null 2>&1;then echo accepted_injected_domain;exit 1;fi
printf 'evil injection\n' > "$q/secret"
if sh "$here/deploy/install-vps.sh" render vpn.example.com "$q/output" "$q/secret" >/dev/null 2>&1;then echo accepted_injected_path;exit 1;fi
if [ -n "${XRAY_TEST_BIN:-}" ];then "$XRAY_TEST_BIN" run -test -config "$q/output/xray.json";fi
printf 'VPS render tests passed.\n'
# A reviewed reconfiguration may enable missing statistics only. Other user,
# transport or routing changes cannot be overwritten by the managed maintenance.
python3 - "$q/output/xray.json" "$q/old.json" "$q/foreign.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]));x['api']['services']=['HandlerService'];del x['stats'];del x['policy'];json.dump(x,open(sys.argv[2],'w'))
x['inbounds'][0]['settings']['clients']=[{'id':'10000000-0000-4000-8000-000000000001'}];json.dump(x,open(sys.argv[3],'w'))
PY
test "$(sh "$here/deploy/install-vps.sh" reconfigure-diff "$q/old.json" "$q/output/xray.json")" = stats
if sh "$here/deploy/install-vps.sh" reconfigure-diff "$q/foreign.json" "$q/output/xray.json" >/dev/null 2>&1;then echo unsafe_reconfiguration;exit 1;fi

if [ -n "${XRAY_TEST_BIN:-}" ];then
 cp "$q/old.json" "$q/reconfigure-backup-fixture"
 sh "$here/deploy/install-vps.sh" reconfigure-backup-validate "$XRAY_TEST_BIN" "$q/reconfigure-backup-fixture"
 printf 'invalid JSON' > "$q/reconfigure-backup-fixture"
 if sh "$here/deploy/install-vps.sh" reconfigure-backup-validate "$XRAY_TEST_BIN" "$q/reconfigure-backup-fixture";then echo accepted_invalid_backup;exit 1;fi
fi
