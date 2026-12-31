#!/bin/sh
# The official release embeds the independent version, exact release tag and named ECDSA P-256 public key at the marker below.
# An unbuilt source copy cannot bootstrap a host.
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
unset rel_version rel_tag rel_pub base dwork
# XR_SIGNED_RELEASE_CONSTANTS
base=''
dwork=''
die(){ printf '%s\n' "$*" >&2; exit 1; }
sc(){ systemctl "$@"; }
post_check(){
  active_id=$(sc show --property=InvocationID --value xrpanel-agent.service) || return 1
  case "$active_id" in ''|*[!0-9a-fA-F]*) return 1;;esac
  [ "${#active_id}" -eq 32 ] || return 1
  n=0
  while [ "$n" -lt 45 ];do
    sc is-active --quiet xrpanel-agent.service || return 1
    [ "$(sc show --property=InvocationID --value xrpanel-agent.service)" = "$active_id" ] || return 1
    if "$base/usr/local/bin/xrpanel-agent" doctor --env-file "$base/etc/xrpanel/agent.env" --service-invocation "$active_id" >/dev/null 2>&1;then return 0;fi
    sleep 1;n=$((n+1))
  done
  printf 'The service did not confirm a healthy local API report for this systemd invocation.\n' >&2
  return 1
}
safe_target(){ [ ! -L "$1" ] && { [ ! -e "$1" ] || [ -f "$1" ]; }; }
atomic_install(){
  ai_src=$1 ai_target=$2 ai_mode=$3
  safe_target "$ai_target" || return 1
  ai_tmp=$(mktemp "$(dirname "$ai_target")/.xrpanel-agent-XXXXXX") || return 1
  if install -m "$ai_mode" -- "$ai_src" "$ai_tmp" && mv -fT -- "$ai_tmp" "$ai_target"; then return 0; fi
  rm -f -- "$ai_tmp"; return 1
}
restore_one(){
  if [ -f "$1" ]; then atomic_install "$1" "$2" "$3";else rm -f -- "$2";fi
}
apply_release(){
  bin="$base/usr/local/bin/xrpanel-agent"; unit="$base/etc/systemd/system/xrpanel-agent.service"
  safe_target "$bin" && safe_target "$unit" || die 'Refusing a symlink/non-regular target.'
  previous=$(mktemp -d "$base/etc/xrpanel/previous.XXXXXXXX") || return 1
  if [ -f "$bin" ];then cp -p -- "$bin" "$previous/agent" || return 1;fi
  if [ -f "$unit" ];then cp -p -- "$unit" "$previous/service" || return 1;fi
  was_up=no;was_enabled=no
  if sc is-active --quiet xrpanel-agent.service;then was_up=yes;fi
  if sc is-enabled --quiet xrpanel-agent.service;then was_enabled=yes;fi
  needs_rollback=yes
  rollback(){
    [ "$needs_rollback" = yes ] || return 0
    needs_rollback=no
    sc stop xrpanel-agent.service >/dev/null 2>&1 || :
    restore_one "$previous/agent" "$bin" 0755 || printf 'Could not restore binary: %s\n' "$previous" >&2
    if [ "$was_enabled" = no ];then sc disable xrpanel-agent.service >/dev/null 2>&1 || :;fi
    restore_one "$previous/service" "$unit" 0644 || printf 'Could not restore unit: %s\n' "$previous" >&2
    sc daemon-reload || :
    if [ "$was_enabled" = yes ];then sc enable xrpanel-agent.service >/dev/null 2>&1 || :;fi
    if [ "$was_up" = yes ];then sc restart xrpanel-agent.service || printf 'Previous unit did not restart; check the journal.\n' >&2;fi
    printf 'Installation failed. Previous files: %s. agent.env and state were kept.\n' "$previous" >&2
  }
  trap 'rollback; exit 1' HUP INT TERM
  if atomic_install "$1" "$bin" 0755 && atomic_install "$2" "$unit" 0644 &&
     sc daemon-reload && sc enable xrpanel-agent.service && sc restart xrpanel-agent.service && post_check; then
    needs_rollback=no;trap - HUP INT TERM
    printf 'xrpanel-agent is active. Previous binary/unit, if any: %s\n' "$previous"
    return 0
  fi
  rollback;trap - HUP INT TERM;return 1
}
asset(){
  if [ -n "$bundle" ];then [ -f "$bundle/$1" ] && cp -- "$bundle/$1" "$dwork/$1"
  else curl --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 10 --max-time 120 --max-filesize 67108864 -fsSL "https://github.com/ttys83/xrpanel/releases/download/$rel_tag/$1" -o "$dwork/$1";fi
}
digest_ok(){
  want=$(LC_ALL=C awk -v file="$1" 'NF==2 && $2==file && length($1)==64 && $1 !~ /[^0-9a-f]/ {n++;h=$1} END{if(n==1)print h;else exit 1}' "$dwork/SHA256SUMS") || return 1
  actual=$(sha256sum "$dwork/$1") || return 1;[ "$want" = "${actual%% *}" ]
}
main(){
  [ -n "${rel_version:-}" ] && [ -n "${rel_tag:-}" ] && [ -n "${rel_pub:-}" ] || die 'Source installer is not a trusted release. Use the SHA-pinned command in the panel.'
  case "$rel_version" in *[!0-9.]*)die 'Invalid embedded agent version.';;esac
  printf %s "$rel_version" | grep -Eq '^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$' &&
    [ "$rel_tag" = "agent-v$rel_version" ] || die 'Invalid embedded agent version or release tag.'
  major=${rel_version%%.*};rest=${rel_version#*.};minor=${rest%%.*};patch=${rest#*.}
  if [ "$major" -le 1 ] && { [ "$major" -lt 1 ] || [ "$minor" -lt 2 ] || { [ "$minor" -eq 2 ] && [ "$patch" -le 1 ]; }; };then
    die 'Legacy agent versions cannot be published with a new agent tag.'
  fi
  check=no;bundle=''
  while [ "$#" -gt 0 ];do case "$1" in
    --verify-only) check=yes;shift;;
    --bundle-dir) [ "$#" -ge 2 ] || die 'Expected directory';bundle=$(CDPATH= cd -- "$2" && pwd);shift 2;;
    --help) printf '%s\n' 'install-agent.sh [--verify-only] [--bundle-dir DIR] [--deploy-vps plan|apply|verify|reconfigure-plan|reconfigure-apply|reconfigure-recover --domain DOMAIN --email ACME_EMAIL [--plan-id PLAN_ID]] --panel HTTPS_ORIGIN [--code-file FILE | --code-stdin] [--unit UNIT --api LOOPBACK:PORT --config FILE | --confdir DIR]';return;;
    *)break;;
  esac;done
  vps_action='';vps_domain='';vps_email=''
  if [ "${1:-}" = --deploy-vps ];then
    [ "$#" -ge 6 ] && [ "$3" = --domain ] && [ "$5" = --email ] || die 'Expected --deploy-vps plan|apply|verify --domain DOMAIN --email ACME_EMAIL.'
    vps_action=$2;vps_domain=$4;vps_email=$6;shift 6
    case "$vps_action" in plan|verify|reconfigure-plan|reconfigure-recover) [ "$#" = 0 ] || die 'Maintenance does not enroll.';;reconfigure-apply) [ "$#" = 2 ] && [ "$1" = --plan-id ] || die 'Expected --plan-id from the reviewed plan.';vps_plan_id=$2;shift 2;;apply) [ "$#" -gt 0 ] || die 'Apply requires enrollment options.';;*)die 'Unknown VPS operation.';;esac
  fi
  [ "$(uname -s)" = Linux ] || die 'Only Linux is supported.'
  case "$(uname -m)" in x86_64|amd64) arch=amd64; machine='62 0';; aarch64|arm64) arch=arm64;machine='183 0';; *)die 'Supported architectures: Linux amd64 / arm64.';;esac
  dwork=$(mktemp -d); trap 'test -z "$dwork" || rm -rf -- "$dwork"' EXIT
  for c in openssl sha256sum base64 od awk;do command -v "$c" >/dev/null || die "Missing program: $c";done
  asset SHA256SUMS && asset SHA256SUMS.sig || die 'Cannot download the official signed manifest. Check DNS/HTTPS, version and release.'
  # P-256 ECDSA signatures are ASN.1 DER, not a fixed raw 64-byte pair.
  sig_size=$(wc -c < "$dwork/SHA256SUMS.sig")
  [ "$(wc -c < "$dwork/SHA256SUMS")" -le 16384 ] &&
    [ "$sig_size" -ge 8 ] && [ "$sig_size" -le 72 ] || die 'Invalid signed manifest.'
  printf %s "$rel_pub" | base64 -d > "$dwork/pub.der" || die 'Invalid embedded release key.'
  # Exact SPKI algorithm OID + named prime256v1 OID + uncompressed point.
  [ "$(wc -c < "$dwork/pub.der")" -eq 91 ] &&
  [ "$(od -An -v -tx1 -N27 "$dwork/pub.der" | tr -d '[:space:]')" = '3059301306072a8648ce3d020106082a8648ce3d03010703420004' ] ||
    die 'Embedded signing key must be named ECDSA P-256.'
  openssl pkey -pubin -inform DER -in "$dwork/pub.der" -pubout > "$dwork/pub.pem" 2>/dev/null ||
    die 'Invalid embedded release key.'
  openssl dgst -sha256 -verify "$dwork/pub.pem" -signature "$dwork/SHA256SUMS.sig" "$dwork/SHA256SUMS" >/dev/null 2>&1 ||
    die 'Invalid release signature. Nothing installed.'
  [ "$(head -n 1 "$dwork/SHA256SUMS")" = "# xrpanel-agent version=$rel_version tag=$rel_tag" ] || die 'Signed manifest is for another release.'
  name="xrpanel-agent-linux-$arch"
  for a in "$name" xrpanel-agent.service install-vps.sh; do asset "$a" && digest_ok "$a" || die "Checksum verification failed for $a. Nothing installed.";done
  actual=$(od -An -tu1 -j18 -N2 "$dwork/$name" | awk '{$1=$1;print}');[ "$actual" = "$machine" ] || die 'Wrong binary architecture.'
  [ "$check" = no ] || { printf 'Verified official agent release %s (%s).\n' "$rel_tag" "$arch";return; }
  [ "$(id -u)" -eq 0 ] || die 'Installation needs root (use sudo).'
  [ -d /run/systemd/system ] && sc show --property=Version --value >/dev/null || die 'Running systemd is required. No system files changed.'
  case "$vps_action" in
   plan|verify|reconfigure-recover) sh "$dwork/install-vps.sh" "$vps_action" "$vps_domain" "$vps_email";return;;
   reconfigure-plan) chmod 0755 "$dwork/$name";XRPANEL_DIAGNOSTIC_BIN="$dwork/$name" sh "$dwork/install-vps.sh" "$vps_action" "$vps_domain" "$vps_email";return;;
   reconfigure-apply) sh "$dwork/install-vps.sh" "$vps_action" "$vps_domain" "$vps_email" "$vps_plan_id";return;;
  esac
  # Allow only documented setup options: the production service owns one fixed env path.
  for opt in "$@";do case "$opt" in --env-file*|-env-file*|--help|-h)die 'The installer must use /etc/xrpanel/agent.env.';;esac;done
  for dir in /usr/local/bin /etc/systemd/system /etc/xrpanel;do
    [ ! -L "$dir" ] || die "Unsafe installation directory: $dir"
    if [ ! -e "$dir" ];then case "$dir" in /etc/xrpanel) install -d -m 0700 "$dir";; *) install -d -m 0755 "$dir";;esac;fi
    [ -d "$dir" ] || die "Expected directory: $dir"
    [ "$(stat -c %u "$dir")" = 0 ] && [ $((0$(stat -c %a "$dir") & 0022)) -eq 0 ] || die "Directory must be root-owned and not writable by others: $dir"
  done
  chmod 0700 /etc/xrpanel
  safe_target /etc/xrpanel/install.lock || die 'Unsafe lock path.'
  exec 9>>/etc/xrpanel/install.lock
  flock -n 9 || die 'Another xrpanel installation is running.'
  if [ "$vps_action" = apply ];then
    # These options are fixed by the signed dedicated VPS template. Reject caller
    # overrides rather than allowing a second incompatible or public inbound.
    for opt in "$@";do case "$opt" in --unit*|-unit*|--api*|-api*|--config*|-config*|--confdir*|-confdir*|--xray-bin*|-xray-bin*)die 'The dedicated VPS uses fixed local settings.';;esac;done
    sh "$dwork/install-vps.sh" apply "$vps_domain" "$vps_email" || die 'Standard VPS configuration did not finish.'
    set -- "$@" --unit xrpanel-xray.service --api 127.0.0.1:10085 --config /etc/xrpanel-vps/xray.json --xray-bin /usr/local/lib/xrpanel-vps/xray
  fi
  # Stage in a trusted, executable directory even if /tmp is mounted noexec.
  stage=$(mktemp /usr/local/bin/.xrpanel-setup-XXXXXX)
  trap 'rm -f -- "$stage"; rm -rf -- "$dwork"' EXIT
  install -m 0755 "$dwork/$name" "$stage"
  [ "$("$stage" version)" = "xrpanel-agent $rel_version" ] || die 'Agent version differs from the signed bootstrap.'
  "$stage" enroll "$@" || die 'Enrollment did not finish. Previous configuration and saved attempt were kept.'
  "$stage" doctor --env-file /etc/xrpanel/agent.env || die 'Local Xray or panel identity was not verified. Agent files not replaced.'
  apply_release "$dwork/$name" "$dwork/xrpanel-agent.service"
}
main "$@"
