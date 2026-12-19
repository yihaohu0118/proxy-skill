# shellcheck shell=bash
# Source me:  source hf_env.sh <dilab|linslab|laptop|off>
# Sets the standard proxy variables for the given machine. Never echoes values.
_hf_cdn_noproxy="cdn.hf.co,.cdn.hf.co,xethub.hf.co,.xethub.hf.co,amazonaws.com,.amazonaws.com"
case "${1:-}" in
  dilab)
    # DILab has no direct internet: everything, including the HF CDN, must go through the company proxy
    [ -n "${COMPANY_PROXY_URL:-}" ] || { echo "hf_env: COMPANY_PROXY_URL not set (load config.env first)" >&2; return 1; }
    export http_proxy="$COMPANY_PROXY_URL" https_proxy="$COMPANY_PROXY_URL" HTTP_PROXY="$COMPANY_PROXY_URL" HTTPS_PROXY="$COMPANY_PROXY_URL"
    export no_proxy="localhost,127.0.0.1,::1${COMPANY_NO_PROXY:+,$COMPANY_NO_PROXY}" NO_PROXY="localhost,127.0.0.1,::1${COMPANY_NO_PROXY:+,$COMPANY_NO_PROXY}";;
  linslab)
    _p="http://127.0.0.1:${LINSLAB_TUNNEL_PORT:-37897}"
    export http_proxy="$_p" https_proxy="$_p" HTTP_PROXY="$_p" HTTPS_PROXY="$_p"
    # API through the tunnel, large files straight from the HF CDN (about 7x faster than through the tunnel)
    export no_proxy="localhost,127.0.0.1,::1,$_hf_cdn_noproxy" NO_PROXY="localhost,127.0.0.1,::1,$_hf_cdn_noproxy"
    export HF_HUB_DISABLE_XET=1;;
  laptop)
    _p="http://127.0.0.1:${LAPTOP_PROXY_PORT:-7897}"
    export http_proxy="$_p" https_proxy="$_p" HTTP_PROXY="$_p" HTTPS_PROXY="$_p"
    # same as LinsLab: the HF CDN is much faster direct than through the local proxy
    export no_proxy="localhost,127.0.0.1,::1,$_hf_cdn_noproxy" NO_PROXY="localhost,127.0.0.1,::1,$_hf_cdn_noproxy";;
  off)
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY;;
  *) echo "usage: source hf_env.sh <dilab|linslab|laptop|off>" >&2; return 2;;
esac
export HF_HUB_DISABLE_TELEMETRY=1
echo "hf_env: proxy mode '${1}' set (HTTPS_PROXY $( [ -n "${HTTPS_PROXY:-}" ] && echo 已设置 || echo 未设置 ))" >&2
