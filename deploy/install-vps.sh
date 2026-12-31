#!/bin/sh
# XRPanel standard VPS. Execute only through the signature-verified agent bootstrap.
# Automatically provisions only a dedicated Debian 13 host. Existing unowned VPSs are diagnose-only; explicitly reviewed statistics maintenance is bounded to owned deployments.
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
cfg=/etc/xrpanel-vps
lib=/usr/local/lib/xrpanel-vps
nginx_cfg=/etc/nginx/conf.d/xrpanel-vps.conf
unit=/etc/systemd/system/xrpanel-xray.service
hook=/etc/letsencrypt/renewal-hooks/deploy/50-xrpanel-nginx
webroot=/var/lib/xrpanel-vps/acme
xray_version=26.12.22
fail(){ printf '%s\n' "$*" >&2; exit 1; }
valid_domain(){
 [ "${#1}" -le 253 ] && printf '%s\n' "$1" | LC_ALL=C grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$'
}
valid_email(){ [ "${#1}" -le 254 ] && printf '%s\n' "$1" | LC_ALL=C grep -Eq '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]+$'; }
render(){
 d=$1 out=$2 secret_file=$3
 valid_domain "$d" || fail 'Expected a lowercase fully qualified DNS name.'
 [ -d "$out" ] && [ -f "$secret_file" ] && [ ! -L "$secret_file" ] || fail 'Invalid staging directory or secret file.'
 secret=$(cat "$secret_file");printf '%s\n' "$secret" | LC_ALL=C grep -Eq '^[a-f0-9]{48}$' || fail 'Invalid local secret path.'
 route="/$secret/"
 cat > "$out/xray.json" <<JSON
{"log":{"access":"none","loglevel":"warning"},"inbounds":[{"tag":"xrpanel-vless","listen":"127.0.0.1","port":20000,"protocol":"vless","settings":{"clients":[],"decryption":"none"},"streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{"path":"$route","mode":"packet-up"}}}],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"}],"routing":{"domainStrategy":"IPIfNonMatch","rules":[{"type":"field","ip":["0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.168.0.0/16","224.0.0.0/4","::/128","::1/128","fc00::/7","fe80::/10","ff00::/8"],"outboundTag":"blocked"}]},"api":{"tag":"api","listen":"127.0.0.1:10085","services":["HandlerService","StatsService"]},"stats":{},"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}}}
JSON
 cat > "$out/nginx-http.conf" <<NGINX
server {
    listen 80;
    listen [::]:80;
    server_name $d;
    access_log off;
    location ^~ /.well-known/acme-challenge/ { root $webroot; }
    location / { return 404; }
}
NGINX
 cat "$out/nginx-http.conf" > "$out/nginx-tls.conf"
 cat >> "$out/nginx-tls.conf" <<NGINX
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name $d;
    ssl_certificate /etc/letsencrypt/live/$d/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$d/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    access_log off;
    location $route {
        access_log off;
        error_log /dev/null emerg;
        client_max_body_size 0;
        proxy_pass http://127.0.0.1:20000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header Connection "";
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 315s;
        proxy_send_timeout 315s;
        client_body_timeout 315s;
    }
    location / { return 404; }
}
NGINX
 cat > "$out/xrpanel-xray.service" <<UNIT
[Unit]
Description=XRPanel dedicated Xray core
After=network-online.target
Wants=network-online.target

[Service]
User=xrpanel-xray
Group=xrpanel-xray
ExecStart=$lib/xray run -config $cfg/xray.json
Restart=on-failure
RestartSec=3s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT
 cat > "$out/certbot-hook" <<'HOOK'
#!/bin/sh
# Load the renewed certificate only if the combined configuration remains valid.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
nginx -t >/dev/null 2>&1
systemctl reload nginx.service
HOOK
 # Never print the generated config or path to stdout/stderr.
}
root_systemd(){
 [ "$(id -u)" = 0 ] || fail 'Run as root.'
 [ "$(uname -s)" = Linux ] && [ -d /run/systemd/system ] && systemctl show --property=Version --value >/dev/null || fail 'Linux with running systemd is required.'
}
root_os(){
 root_systemd
 test -f /etc/os-release || fail 'Unknown Linux distribution.'
 # /etc/os-release is a host-owned configuration, not remote input.
 . /etc/os-release
 [ "${ID:-}" = debian ] && [ "${VERSION_ID:-}" = 13 ] || fail 'Only Debian 13 is supported for automatic deployment or maintenance.'
 case $(uname -m) in x86_64|amd64) zip=Xray-linux-64.zip;expected=70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e;;aarch64|arm64)zip=Xray-linux-arm64-v8a.zip;expected=8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6;;*)fail 'Only amd64 and arm64 are supported.';;esac
}
owned(){ [ -d "$cfg" ] && [ ! -L "$cfg" ] && [ -f "$cfg/owner" ] && [ ! -L "$cfg/owner" ] && [ "$(stat -c %u "$cfg")" = 0 ] && [ "$(cat "$cfg/owner")" = "xrpanel-vps:$domain" ]; }
safe_target(){ [ ! -L "$1" ] && { [ ! -e "$1" ] || [ -f "$1" ]; }; }
safe_dir(){ [ ! -L "$1" ] && { [ ! -e "$1" ] || { [ -d "$1" ] && [ "$(stat -c %u "$1")" = 0 ] && [ $((0$(stat -c %a "$1") & 0022)) -eq 0 ]; }; }; }
preflight(){
 valid_domain "$domain" || fail 'Expected a lowercase fully qualified DNS name.'
 valid_email "$email" || fail 'Expected a valid ACME email address.'
 if [ "${action:-}" != reconfigure-recover ];then getent ahosts "$domain" >/dev/null || fail 'DNS does not resolve the domain.';fi
 for p in "$cfg" "$lib" /var/lib/xrpanel-vps /etc/nginx/conf.d /etc/letsencrypt/renewal-hooks/deploy;do safe_dir "$p" || fail 'Unsafe deployment directory.';done
 for p in "$nginx_cfg" "$unit" "$hook" "$lib/xray" "$cfg/xray.json" "$cfg/path" "$cfg/owner" "$cfg/applied" "$cfg/xray.sha256" "$cfg/in-progress" "$cfg/reconfigure.pending";do safe_target "$p" || fail 'Unsafe deployment target.';done
 if owned;then return;fi
 [ ! -e "$cfg" ] && [ ! -e "$lib" ] && [ ! -e /var/lib/xrpanel-vps ] && [ ! -e "$unit" ] && [ ! -e "$nginx_cfg" ] && [ ! -e "$hook" ] || fail 'Existing or foreign configuration: only read-only diagnosis is allowed.'
 if systemctl is-active --quiet nginx.service || systemctl is-active --quiet xray.service || [ -e /etc/nginx ] || [ -e /etc/letsencrypt ] || [ -e /usr/local/etc/xray ] || command -v xray >/dev/null;then fail 'Existing VPS detected: use the configured VPS / diagnostic workflow.';fi
 if getent passwd xrpanel-xray >/dev/null; then fail 'Existing xrpanel-xray account is not owned by this installer.';fi
 if command -v ss >/dev/null;then if ss -H -ltn | awk '{print $4}' | grep -Eq ':(80|443|10085|20000)$';then fail 'One of the required ports is already used.';fi;fi
}
verify() (
 owned && [ -f "$cfg/applied" ] || fail 'No completed standard deployment for this domain.'
 stage=$(mktemp -d);render "$domain" "$stage" "$cfg/path"
 cmp -s "$stage/xray.json" "$cfg/xray.json" && cmp -s "$stage/nginx-tls.conf" "$nginx_cfg" && cmp -s "$stage/xrpanel-xray.service" "$unit" && cmp -s "$stage/certbot-hook" "$hook" || { rm -rf "$stage";fail 'Managed files have changed; diagnostic review is required.'; }
 rm -rf "$stage"
 [ -f "$cfg/xray.sha256" ] && sha256sum -c --status "$cfg/xray.sha256" || fail 'Managed Xray binary has changed.'
 "$lib/xray" run -test -config "$cfg/xray.json" >/dev/null 2>&1 || fail 'Xray configuration check failed.'
 nginx -t >/dev/null 2>&1 || fail 'Nginx configuration check failed.'
 systemctl is-active --quiet xrpanel-xray.service && systemctl is-active --quiet nginx.service || fail 'Xray or Nginx is inactive.'
 systemctl is-enabled --quiet certbot.timer && systemctl is-active --quiet certbot.timer || fail 'Certificate renewal timer is inactive.'
 "$lib/xray" api inbounduser -s=127.0.0.1:10085 -tag=xrpanel-vless -t=4 >/dev/null 2>&1 || fail 'Local HandlerService/inbound check failed.'
 "$lib/xray" api statsquery -s=127.0.0.1:10085 -pattern=user\>\>\>aironet. -reset=false -t=4 >/dev/null 2>&1 || fail 'Local StatsService check failed.'
 openssl x509 -in "/etc/letsencrypt/live/$domain/fullchain.pem" -noout -checkend 0 >/dev/null 2>&1 || fail 'Certificate expired or unavailable.'
 curl --proto '=https' --noproxy '*' --resolve "$domain:443:127.0.0.1" --connect-timeout 5 --max-time 10 -sS -o /dev/null "https://$domain/" 2>/dev/null || fail 'Local TLS certificate or Nginx check failed.'
 printf '%s\n' 'Standard local VPS verified. External VLESS connectivity requires a separate client test.'
)
put(){ src=$1 dest=$2 mode=$3 group=$4; safe_target "$dest" || return 1; new=$(mktemp "$(dirname "$dest")/.xrpanel-write-XXXXXX");if ! install -o root -g "$group" -m "$mode" "$src" "$new" || ! mv -fT -- "$new" "$dest";then rm -f "$new";return 1;fi; }
# First install starts only owned files/services. On failure roll back all configuration;
# apt packages and ACME certificate/cache remain installed (safe to resume, no reissue).
rollback(){
 systemctl stop xrpanel-xray.service >/dev/null 2>&1 || :
 systemctl disable xrpanel-xray.service >/dev/null 2>&1 || :
 systemctl stop nginx.service >/dev/null 2>&1 || :
 systemctl disable nginx.service >/dev/null 2>&1 || :
 systemctl disable --now certbot.timer >/dev/null 2>&1 || :
 for p in "$unit" "$nginx_cfg" "$hook" "$cfg/xray.json" "$cfg/applied" "$cfg/xray.sha256";do if [ -f "$p" ] && [ ! -L "$p" ];then rm -f -- "$p";fi;done
 systemctl daemon-reload >/dev/null 2>&1 || :
 printf '%s\n' 'Deployment did not finish. Managed service configuration rolled back; packages and any issued certificate are retained for retry.' >&2
}
apply(){
 if ! owned;then install -d -o root -m 0700 "$cfg";printf '%s\n' "xrpanel-vps:$domain" > "$cfg/owner"; fi
 safe_target "$cfg/lock" || fail 'Unsafe lock path.';exec 8>>"$cfg/lock";flock -n 8 || fail 'Another deployment is in progress.'
 if [ -f "$cfg/applied" ];then
   if [ ! -f "$cfg/in-progress" ];then verify;return;fi
   if verify;then rm -f -- "$cfg/in-progress";return;fi
 fi
 # A terminated process cannot leave unowned services; resume by restoring the
 # dedicated first-install workspace before reapplying. No arbitrary VPS is touched.
 if [ -f "$cfg/in-progress" ];then rollback;fi
 printf '%s\n' "installing" > "$cfg/in-progress";sync -f "$cfg"
 stage=$(mktemp -d);trap 'rc=$?;trap - EXIT HUP INT TERM;rm -rf "$stage";if [ "$rc" -ne 0 ];then rollback;fi;exit "$rc"' EXIT
 trap 'exit 1' HUP INT TERM
 export DEBIAN_FRONTEND=noninteractive
 apt-get update >/dev/null 2>&1 || fail 'APT update failed.'
 apt-get install -y --no-install-recommends nginx certbot ca-certificates curl openssl unzip iproute2 util-linux >/dev/null 2>&1 || fail 'APT package installation failed.'
 dpkg --compare-versions "$(dpkg-query -W -f='${Version}' nginx)" ge 1.26.3 && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' certbot)" ge 4.0 || fail 'Nginx >=1.26.3 and Certbot >=4.0 are required.'
 if ! getent passwd xrpanel-xray >/dev/null;then useradd --system --no-create-home --shell /usr/sbin/nologin xrpanel-xray;fi
 install -d -o root -g xrpanel-xray -m 0750 "$cfg"
 install -d -o root -m 0755 "$lib" "$webroot" /etc/letsencrypt/renewal-hooks/deploy
 if [ ! -f "$cfg/path" ];then openssl rand -hex 24 > "$cfg/path";chmod 0600 "$cfg/path";fi
 render "$domain" "$stage" "$cfg/path"
 curl --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 180 --retry 2 -fsSL "https://github.com/XTLS/Xray-core/releases/download/v$xray_version/$zip" -o "$stage/xray.zip" || fail 'Pinned Xray download failed.'
 printf '%s  %s\n' "$expected" "$stage/xray.zip" | sha256sum -c --status || fail 'Xray download checksum mismatch.'
 unzip -p "$stage/xray.zip" xray > "$stage/xray" || fail 'Xray archive invalid.';chmod 0755 "$stage/xray"
 put "$stage/xray" "$lib/xray" 0755 root
 "$lib/xray" run -test -config "$stage/xray.json" >/dev/null 2>&1 || fail 'Staged Xray configuration invalid.'
 "$lib/xray" version | grep -q "^Xray $xray_version " || fail 'Xray version mismatch.'
 sha256sum "$lib/xray" > "$cfg/xray.sha256";sync -f "$cfg"
 put "$stage/xray.json" "$cfg/xray.json" 0640 xrpanel-xray
 put "$stage/xrpanel-xray.service" "$unit" 0644 root
 # Validate the new vhost alone before including it into the system configuration.
 printf 'events {}\nhttp { include %s; }\n' "$stage/nginx-http.conf" > "$stage/nginx-test.conf"
 nginx -t -c "$stage/nginx-test.conf" >/dev/null 2>&1 || fail 'Staged HTTP vhost invalid.'
 put "$stage/nginx-http.conf" "$nginx_cfg" 0600 root
 nginx -t >/dev/null 2>&1 || fail 'Combined Nginx HTTP config invalid.'
 systemctl enable --now nginx.service >/dev/null 2>&1;systemctl reload nginx.service >/dev/null 2>&1
 certbot certonly --webroot -w "$webroot" --cert-name "$domain" -d "$domain" --email "$email" --agree-tos --non-interactive --keep-until-expiring >/dev/null 2>&1 || fail 'ACME HTTP-01 failed. Check DNS and public port 80.'
 printf 'events {}\nhttp { include %s; }\n' "$stage/nginx-tls.conf" > "$stage/nginx-test.conf"
 nginx -t -c "$stage/nginx-test.conf" >/dev/null 2>&1 || fail 'Staged TLS vhost invalid.'
 put "$stage/nginx-tls.conf" "$nginx_cfg" 0600 root
 nginx -t >/dev/null 2>&1 || fail 'Combined Nginx TLS config invalid.'
 put "$stage/certbot-hook" "$hook" 0755 root
 systemctl daemon-reload >/dev/null 2>&1
 systemctl enable --now xrpanel-xray.service >/dev/null 2>&1
 systemctl reload nginx.service >/dev/null 2>&1
 systemctl enable --now certbot.timer >/dev/null 2>&1
 : > "$cfg/applied";sync -f "$cfg"
 verify
 rm -f -- "$cfg/in-progress";rm -rf -- "$stage";trap - EXIT HUP INT TERM
}
# Only an explicitly supported change can pass the maintenance eligibility
# check. Existing user UUIDs, routing, proxy paths, TLS and credentials are
# never rewritten by this action. Return a categorical difference only.
reconfigure_diff(){
 python3 - "$1" "$2" <<'PYCODE'
import json, sys, copy
try:
 old=json.load(open(sys.argv[1])); new=json.load(open(sys.argv[2]))
 if old==new: print('none'); sys.exit(0)
 x=copy.deepcopy(old)
 services=x['api']['services']
 if not isinstance(services,list) or 'HandlerService' not in services or len(set(services))!=len(services) or any(t not in ('HandlerService','StatsService') for t in services): raise ValueError()
 x['api']['services']=new['api']['services']
 if 'stats' in x and x['stats']!={}: raise ValueError()
 x['stats']={}
 p=x.setdefault('policy',{}).setdefault('levels',{}).setdefault('0',{})
 for k in ('statsUserUplink','statsUserDownlink'):
  if k in p and not isinstance(p[k],bool): raise ValueError()
  p[k]=True
 if x!=new: raise ValueError()
 print('stats')
except (OSError,ValueError,TypeError,KeyError,AttributeError): sys.exit(2)
PYCODE
}
read_only_existing(){
 printf '%s\n' 'Existing VPS diagnostic (no changes): automatic maintenance requires an owned, unambiguous managed configuration.'
 for service in nginx.service xray.service xrpanel-xray.service certbot.timer;do
   if systemctl is-active --quiet "$service";then printf '%s: active\n' "$service";else printf '%s: not active / not present\n' "$service";fi
 done
 if getent ahosts "$domain" >/dev/null;then printf '%s\n' 'DNS: resolves';else printf '%s\n' 'DNS: not confirmed';fi
 if command -v nginx >/dev/null;then if nginx -t >/dev/null 2>&1;then printf '%s\n' 'Nginx syntax: valid';else printf '%s\n' 'Nginx syntax: not confirmed';fi;fi
 if [ -f /etc/xrpanel/agent.env ] && [ -x "${XRPANEL_DIAGNOSTIC_BIN:-/usr/local/bin/xrpanel-agent}" ];then
   timeout 30 "${XRPANEL_DIAGNOSTIC_BIN:-/usr/local/bin/xrpanel-agent}" doctor || printf '%s\n' 'Agent diagnostic could not be completed.'
 else printf '%s\n' 'Agent is not enrolled; use the configured-VPS discovery workflow.';fi
 printf '%s\n' 'BLOCKED: review the existing configuration and migration report manually; no unowned files can be overwritten.'
}
review(){
 # A lock is held for apply; plan itself uses no persistent writes. This stage
 # contains the path only in a local mode-0700 directory and is never printed.
 owned && [ -f "$cfg/applied" ] && [ ! -f "$cfg/in-progress" ] || return 1
 [ ! -e "$cfg/reconfigure.pending" ] || { printf '%s\n' 'Interrupted maintenance: use reconfigure-recover on the same host.' >&2;return 1; }
 stage=$(mktemp -d);render "$domain" "$stage" "$cfg/path"
 if ! cmp -s "$stage/nginx-tls.conf" "$nginx_cfg" || ! cmp -s "$stage/xrpanel-xray.service" "$unit" || ! cmp -s "$stage/certbot-hook" "$hook";then
  printf '%s\n' 'BLOCKED: Nginx, certificate hook or service definition differs; manual review required.' >&2;return 1
 fi
 if ! sha256sum -c --status "$cfg/xray.sha256";then printf '%s\n' 'BLOCKED: installed Xray binary differs.' >&2;return 1;fi
 if [ "$(stat -c '%u:%G:%a' "$cfg/xray.json")" != '0:xrpanel-xray:640' ];then printf '%s\n' 'BLOCKED: unexpected Xray config ownership/mode.' >&2;return 1;fi
 if ! change=$(reconfigure_diff "$cfg/xray.json" "$stage/xray.json");then printf '%s\n' 'BLOCKED: Xray transport, users, routing, API or other fields differ beyond the supported statistics-only plan.' >&2;return 1;fi
 if ! "$lib/xray" run -test -config "$cfg/xray.json" >/dev/null 2>&1 || ! "$lib/xray" run -test -config "$stage/xray.json" >/dev/null 2>&1 || ! nginx -t >/dev/null 2>&1 || ! systemctl is-active --quiet xrpanel-xray.service || ! systemctl is-active --quiet nginx.service;then
  printf '%s\n' 'BLOCKED: existing or proposed configuration or service state is not healthy.' >&2;return 1
 fi
 if ! "$lib/xray" api inbounduser -s=127.0.0.1:10085 -tag=xrpanel-vless -t=4 >/dev/null 2>&1;then printf '%s\n' 'BLOCKED: cannot prove existing local HandlerService.' >&2;return 1;fi
 # The live API distinguishes configured users from runtime adu grants; do not
 # drop a statically configured user merely because the disk now has clients:[].
 if ! "$lib/xray" api lsi -s=127.0.0.1:10085 -t=4 2>/dev/null | python3 -c 'import json,sys; v=json.load(sys.stdin)["inbounds"]; assert len([i for i in v if i.get("tag")=="xrpanel-vless"])==1; assert all(not i.get("proxySettings",{}).get("users") for i in v)' >/dev/null 2>&1;then
  printf '%s\n' 'BLOCKED: live static users or unknown loaded inbound; review integration manually.' >&2;return 1
 fi
 if [ -n "$(systemctl show --property=DropInPaths --value xrpanel-xray.service)" ];then printf '%s\n' 'BLOCKED: service has unreviewed systemd drop-ins.' >&2;return 1;fi
 if ! openssl x509 -in "/etc/letsencrypt/live/$domain/fullchain.pem" -noout -checkend 0 >/dev/null 2>&1 || ! curl --proto '=https' --noproxy '*' --resolve "$domain:443:127.0.0.1" --connect-timeout 5 --max-time 10 -sS -o /dev/null "https://$domain/" 2>/dev/null;then
   printf '%s\n' 'BLOCKED: current certificate or local TLS endpoint is not verified.' >&2;return 1
 fi
 plan_id=$({ printf '%s\n' 'xrpanel-reconfigure-v1' "$domain" "$change"; for f in "$cfg/owner" "$cfg/path" "$cfg/xray.json" "$cfg/xray.sha256" "$nginx_cfg" "$unit" "$hook" "$stage/xray.json";do sha256sum "$f"|cut -d' ' -f1;done;stat -c '%u:%g:%a' "$cfg/xray.json"; }|sha256sum|cut -d' ' -f1)
 return 0
}
wait_handler(){
 i=0;while [ "$i" -lt 15 ];do
   systemctl is-active --quiet xrpanel-xray.service || return 1
   if "$lib/xray" api inbounduser -s=127.0.0.1:10085 -tag=xrpanel-vless -t=1 >/dev/null 2>&1;then return 0;fi
   i=$((i+1));sleep 1
 done;return 1
}
# Xray's loader requires a recognized file extension even with -format json.
# The private recovery backup intentionally has an extensionless name; stdin:
# validates its exact contents before restoration without renaming it.
validate_backup(){ "$1" run -test -config stdin: < "$2" >/dev/null 2>&1; }
recover_reconfigure(){
 marker="$cfg/reconfigure.pending"
 [ -f "$marker" ] && [ ! -L "$marker" ] || return 1
 name=$(sed -n '1p' "$marker");want=$(sed -n '2p' "$marker")
 printf '%s\n' "$name"|LC_ALL=C grep -Eq '^reconfigure-backup-[a-zA-Z0-9]+$' || return 1
 printf '%s\n' "$want"|LC_ALL=C grep -Eq '^[a-f0-9]{64}$' || return 1
 saved="$cfg/$name"
 [ -f "$saved" ] && [ ! -L "$saved" ] && [ "$(stat -c '%u:%a' "$saved")" = '0:600' ] || return 1
 [ "$(sha256sum "$saved"|cut -d' ' -f1)" = "$want" ] || return 1
 validate_backup "$lib/xray" "$saved" || return 1
 put "$saved" "$cfg/xray.json" 0640 xrpanel-xray || return 1
 sync -f "$cfg"
 systemctl restart xrpanel-xray.service >/dev/null 2>&1 && wait_handler || return 1
 rm -f -- "$marker";sync -f "$cfg"
 printf '%s\n' 'Original configuration restored; Xray HandlerService is available. Backup retained.'
}
maintenance(){
 valid_domain "$domain" && valid_email "$email" || fail 'Invalid domain/email.'
 if ! owned;then [ "$action" = reconfigure-plan ] || fail 'Unowned or different VPS: automatic reconfiguration refused.';read_only_existing;return;fi
 # Safe target and directory checks before even reading the review files.
 preflight
 if [ "$action" = reconfigure-plan ];then
   stage='';trap 'if [ -n "$stage" ];then rm -rf -- "$stage";fi' EXIT
   if ! review;then printf '%s\n' 'No automatic apply allowed; no files changed.';return;fi
   if [ "$change" = none ];then printf '%s\n' 'No changes proposed; current standard configuration matches.';else printf '%s\n' 'Proposed: enable local StatsService and level 0 Upload/Download statistics only. Backup current Xray config, validate, restart Xray (brief interruption), verify; if failure restore original. Nginx, TLS, external endpoint and UUIDs unchanged.';fi
   printf 'PLAN_ID=%s\n' "$plan_id";rm -rf -- "$stage";stage='';trap - EXIT;return
 fi
 safe_target "$cfg/lock" || fail 'Unsafe lock path.';exec 8>>"$cfg/lock";flock -n 8 || fail 'Another deployment/reconfiguration is running.'
 if [ "$action" = reconfigure-recover ];then recover_reconfigure || fail 'Could not restore the pending backup; inspect it locally.';return;fi
 printf '%s\n' "$approved_plan"|LC_ALL=C grep -Eq '^[a-f0-9]{64}$' || fail 'A valid reviewed plan ID is required.'
 stage='';backup='';changed=no
 trap 'rc=$?;trap - EXIT HUP INT TERM; if [ "$rc" -ne 0 ] && [ "$changed" = yes ];then recover_reconfigure || printf "%s\n" "Rollback could not be verified; backup and recovery marker retained." >&2;fi; if [ -n "$stage" ];then rm -rf -- "$stage";fi;exit "$rc"' EXIT
 trap 'exit 1' HUP INT TERM
 review || fail 'This VPS is not eligible for automatic reconfiguration.'
 [ "$approved_plan" = "$plan_id" ] || fail 'Review is stale; generate a new plan without applying anything.'
 if [ "$change" = none ];then verify;return;fi
 backup=$(mktemp "$cfg/reconfigure-backup-XXXXXXXX")
 install -o root -g root -m 0600 "$cfg/xray.json" "$backup"
 { basename "$backup";sha256sum "$backup"|cut -d' ' -f1; } > "$cfg/reconfigure.pending";sync -f "$cfg"
 changed=yes
 put "$stage/xray.json" "$cfg/xray.json" 0640 xrpanel-xray || fail 'Could not replace the reviewed Xray config.'
 sync -f "$cfg"
 systemctl restart xrpanel-xray.service >/dev/null 2>&1 && wait_handler || fail 'Restart of the reviewed Xray configuration failed.'
 verify
 rm -f -- "$cfg/reconfigure.pending";sync -f "$cfg";changed=no
 printf '%s\n' 'Reviewed reconfiguration completed; original backup retained.'
}
case ${1:-} in
 reconfigure-backup-validate) [ "$#" = 3 ] || fail 'reconfigure-backup-validate XRAY BACKUP';validate_backup "$2" "$3";;
 reconfigure-diff) [ "$#" = 3 ] || fail 'reconfigure-diff OLD NEW';reconfigure_diff "$2" "$3";;
 reconfigure-plan|reconfigure-recover|reconfigure-apply)
   action=$1;[ "$#" = 3 ] || { [ "$action" = reconfigure-apply ] && [ "$#" = 4 ]; } || fail 'Expected action DOMAIN ACME_EMAIL [PLAN_ID]'
   if [ "$action" = reconfigure-apply ];then [ "$#" = 4 ] || fail 'Reviewed plan ID required.';else [ "$#" = 3 ] || fail 'Unexpected options.';fi
   domain=$2;email=$3;approved_plan=${4:-};root_systemd
   if [ "$action" != reconfigure-plan ] || owned;then root_os;fi
   maintenance;;
 render) [ "$#" = 4 ] || fail 'render DOMAIN OUTPUT_DIR SECRET_FILE';render "$2" "$3" "$4";;
 plan|apply|verify)
   [ "$#" = 3 ] || fail 'Usage: install-vps.sh plan|apply|verify DOMAIN ACME_EMAIL'
   action=$1;domain=$2;email=$3;root_os;preflight
   case "$action" in
     plan) if owned;then printf '%s\n' 'Managed VPS: verify/resume only.';else printf '%s\n' "New Debian 13 VPS: install Xray $xray_version, Nginx, Certbot; expose TCP 80/443 only; local HandlerService + StatsService; no changes made.";fi;;
     verify) verify;;
     apply) apply;;
   esac;;
 *) fail 'Usage: install-vps.sh plan|apply|verify DOMAIN ACME_EMAIL';;
esac
