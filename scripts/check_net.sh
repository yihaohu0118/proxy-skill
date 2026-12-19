#!/usr/bin/env bash
# Probe internet access from one machine:  bash check_net.sh <laptop|linslab|dilab>
# Prints reachability and speeds only; never prints proxy addresses, hosts or tokens.
set -uo pipefail
. "$(dirname "$0")/load_config.sh" || exit 1
probe='
hf_api="https://huggingface.co/api/models/Qwen/Qwen3-0.6B"
big="https://huggingface.co/Qwen/Qwen3-0.6B/resolve/main/model.safetensors"
code() { local r; r=$(curl -s -o /dev/null -w "%{http_code} %{time_total}s" --connect-timeout 12 -m 25 "$@" 2>/dev/null); case "$r" in 000*|"") echo "不通";; *) echo "$r";; esac; }
speed() { local r; r=$(curl -s -L -o /dev/null -r 0-104857599 -w "%{http_code} %{speed_download}" --connect-timeout 8 -m 90 "$@" 2>/dev/null); case "$r" in 000*|"") echo "不通";; *) echo "$r" | awk "{printf \"%s %.1f MB/s\", \$1, \$2/1e6}";; esac; }
echo "HF API (direct):        $(code -I $hf_api --noproxy "*")"
if [ -n "${P:-}" ]; then
  pc=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 5 -m 8 "$P" 2>/dev/null); [ "${pc:-000}" != "000" ] && echo "proxy TCP:              ok" || echo "proxy TCP:              unreachable"
  echo "HF API (via proxy):     $(code -I -x "$P" $hf_api)"
  echo "HF 100MB (via proxy):   $(speed -x "$P" $big)"
  cdn=$(curl -s -o /dev/null -w "%{redirect_url}" --connect-timeout 6 -m 20 -x "$P" -I $big 2>/dev/null)
  [ -n "$cdn" ] && echo "HF 100MB (CDN direct):  $(speed --noproxy "*" "$cdn")"
  echo "GitHub (via proxy):     $(code -I -x "$P" https://github.com)"
  echo "GitHub (direct):        $(code -I --noproxy "*" https://github.com)"
  echo "PyPI (via proxy):       $(code -I -x "$P" https://pypi.org/simple/)"
else
  echo "proxy:                  未设置"
fi
echo "hf-mirror (direct, public only): $(code -I https://hf-mirror.com --noproxy "*")"
'
split() { local u=${1#*://}; u=${u%%/*}; echo "${u%:*} ${u##*:}"; }
case "${1:-}" in
  laptop)
    P="http://127.0.0.1:${LAPTOP_PROXY_PORT:-7897}"; read -r h p <<<"$(split "$P")"
    P="$P" P_HOST=$h P_PORT=$p bash -c "$probe";;
  linslab)
    P="http://127.0.0.1:${LINSLAB_TUNNEL_PORT:-37897}"; read -r h p <<<"$(split "$P")"
    ssh -o BatchMode=yes -o ConnectTimeout=20 "${LINSLAB_ALIAS:-linslab}" "P='$P' P_HOST=$h P_PORT=$p bash -s" <<<"$probe" 2>&1 | grep -v -i -E "crypto|warning";;
  dilab)
    [ -n "${DILAB_ALIAS:-}" ] && [ -n "${COMPANY_PROXY_URL:-}" ] || { echo "set DILAB_ALIAS and COMPANY_PROXY_URL in config.env" >&2; exit 1; }
    read -r h p <<<"$(split "$COMPANY_PROXY_URL")"
    ssh -o BatchMode=yes -o ConnectTimeout=20 "$DILAB_ALIAS" "P='$COMPANY_PROXY_URL' P_HOST=$h P_PORT=$p bash -s" <<<"$probe" 2>&1 | grep -v -i -E "crypto|warning";;
  *) echo "usage: $0 <laptop|linslab|dilab>" >&2; exit 2;;
esac
