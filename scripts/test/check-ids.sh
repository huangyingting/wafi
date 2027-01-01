#!/usr/bin/env bash
# The repository is public: no Azure account identifiers in it (subscription,
# tenant, client ids). They live in ~/.config/wafi/machines.toml (or the
# WAFI_MACHINES_* variables) and in GitHub secrets
# (docs/development/machines.md, "Azure accounts").
#
#   scripts/test/check-ids.sh
#
# 1. In the operational files (infra, docs, scripts, workflows, deploy and the
#    top-level files), any GUID that looks random fails, unless it is a
#    well-known public id listed below. Placeholders (00000000-..., or
#    11111111-2222-3333-...) have few distinct digits and pass.
# 2. Where the account is configured locally, its subscription and tenant ids
#    must appear nowhere in the tracked files.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

# Built-in Azure role definitions (the same in every tenant).
PUBLIC_IDS=(
  ba92f5b4-2d11-453d-a403-e96b0029c9fe # Storage Blob Data Contributor
)

GUID='[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
fail=0

while IFS=: read -r file id; do
  [[ " ${PUBLIC_IDS[*]} " == *" ${id,,} "* ]] && continue
  distinct=$(tr -d '-' <<<"${id,,}" | fold -w1 | sort -u | wc -l)
  if [ "$distinct" -gt 8 ]; then
    echo "check-ids: $file: $id looks like a real identifier (use a placeholder, or list it in PUBLIC_IDS if it is public)"
    fail=1
  fi
done < <(git grep -IoE "$GUID" -- infra docs scripts .github deploy ':(glob)*' || true)

account=${XDG_CONFIG_HOME:-$HOME/.config}/wafi/machines.toml
for v in "${WAFI_MACHINES_SUBSCRIPTION:-}" "${WAFI_MACHINES_TENANT:-}" \
         $( [ -f "$account" ] && grep -oE "$GUID" "$account" || true ); do
  [ -n "$v" ] || continue
  if git grep -qIi -- "$v"; then
    echo "check-ids: the local account's id ${v:0:8}... is in the repository:"
    git grep -lIi -- "$v" | sed 's/^/  /'
    fail=1
  fi
done

[ "$fail" = 0 ] && echo "check-ids: no account identifiers"
exit "$fail"
