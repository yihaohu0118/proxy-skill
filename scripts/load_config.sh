# shellcheck shell=bash
# Source me: loads ~/.config/proxy-skill/config.env (or ./config.env). Prints only which file was used.
for f in "${PROXY_SKILL_CONFIG:-}" "$HOME/.config/proxy-skill/config.env" "$(dirname "${BASH_SOURCE[0]}")/../config.env"; do
  if [ -n "$f" ] && [ -f "$f" ]; then set -a; . "$f"; set +a; echo "proxy-skill: config loaded ($(basename "$f"))" >&2; return 0 2>/dev/null || exit 0; fi
done
echo "proxy-skill: no config.env found; copy config.example.env to ~/.config/proxy-skill/config.env" >&2
return 1 2>/dev/null || exit 1
