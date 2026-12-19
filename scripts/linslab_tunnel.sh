#!/usr/bin/env bash
# Reverse tunnel: exposes the laptop proxy on the LinsLab login node's loopback.
#   bash linslab_tunnel.sh status|up|down
# Reuses an existing tunnel if the remote port is already listening; only ever stops the pid it started itself.
set -uo pipefail
. "$(dirname "$0")/load_config.sh" || exit 1
A=${LINSLAB_ALIAS:-linslab}; RP=${LINSLAB_TUNNEL_PORT:-37897}; LP=${LAPTOP_PROXY_PORT:-7897}
PIDF="$HOME/.cache/proxy-skill/linslab_tunnel.pid"; mkdir -p "$(dirname "$PIDF")"
remote_listening() { ssh -o BatchMode=yes -o ConnectTimeout=15 "$A" "ss -ltn 2>/dev/null | grep -q '127.0.0.1:$RP '" 2>/dev/null; }
local_proxy_ok() { curl -s -o /dev/null --connect-timeout 5 -m 10 -x "http://127.0.0.1:$LP" -I https://huggingface.co; }
case "${1:-status}" in
  status)
    if remote_listening; then echo "remote port: listening (tunnel up)"; else echo "remote port: not listening"; fi
    if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then echo "own tunnel pid: running"; else echo "own tunnel pid: none"; fi
    local_proxy_ok && echo "laptop proxy: ok" || echo "laptop proxy: NOT reachable";;
  up)
    local_proxy_ok || { echo "laptop proxy not reachable: start the local proxy first" >&2; exit 1; }
    if remote_listening; then echo "tunnel already up on the remote side: reusing it"; exit 0; fi
    nohup ssh -N -o BatchMode=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=4 -o ExitOnForwardFailure=yes \
      -R "127.0.0.1:$RP:127.0.0.1:$LP" "$A" >/dev/null 2>&1 &
    echo $! > "$PIDF"; sleep 4
    remote_listening && echo "tunnel up" || { echo "tunnel failed to come up" >&2; exit 1; };;
  down)
    if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then kill "$(cat "$PIDF")" && rm -f "$PIDF" && echo "own tunnel stopped"
    else echo "no tunnel started by this script is running (other tunnels are left alone)"; fi;;
  *) echo "usage: $0 status|up|down" >&2; exit 2;;
esac
