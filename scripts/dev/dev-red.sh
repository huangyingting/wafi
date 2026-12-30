#!/usr/bin/env bash
# Keeps one issue, labelled dev-red, open while CI fails on dev
# (.github/workflows/dev-red.yml; docs/development/releases.md, "When dev
# is red"):
#
#   scripts/dev/dev-red.sh <ci run id> [--dry-run]
#
# A failed run of ci.yml opens the issue, or comments on the one open:
# the run, its failing jobs, and the commits since the last green run. A
# successful run closes it with the run's link. A cancelled run changes
# nothing. --dry-run prints what it would do. Needs gh (GH_TOKEN with
# issues: write; actions and contents: read); REPO defaults to
# GITHUB_REPOSITORY.
set -euo pipefail
RUN=${1:?usage: dev-red.sh <ci run id> [--dry-run]}
DRY=''
[ "${2:-}" = --dry-run ] && DRY=1
REPO=${REPO:-${GITHUB_REPOSITORY:-huangyingting/wafi}}
LABEL=dev-red

# act <description> <command>...: made, or printed with --dry-run.
act() {
  local what=$1; shift
  if [ -n "$DRY" ]; then echo "would $what"; else "$@" >/dev/null; echo "$what"; fi
}

read -r conclusion sha branch url < <(gh api "repos/$REPO/actions/runs/$RUN" \
  --jq '"\(.conclusion) \(.head_sha) \(.head_branch) \(.html_url)"')
open=$(gh issue list --repo "$REPO" --label "$LABEL" --state open --json number --jq '.[0].number // empty')
echo "run $RUN on $branch at ${sha::8}: $conclusion; open $LABEL issue: ${open:-none}"

case $conclusion in
  success)
    if [ -n "$open" ]; then
      act "comment on and close #$open" gh issue close "$open" --repo "$REPO" \
        --comment "CI is green again on \`$branch\` at ${sha::8}: $url"
    fi ;;
  failure | timed_out | startup_failure)
    jobs=$(gh api "repos/$REPO/actions/runs/$RUN/jobs?per_page=100" \
      --jq '.jobs[] | select(.conclusion == "failure" or .conclusion == "timed_out") | "- [\(.name)](\(.html_url))"')
    green=$(gh api "repos/$REPO/actions/workflows/ci.yml/runs?branch=$branch&status=success&per_page=1" \
      --jq '.workflow_runs[0].head_sha // empty')
    if [ -n "$green" ]; then
      commits=$(gh api "repos/$REPO/compare/$green...$sha" \
        --jq '.commits | reverse | .[:50][] | "- \(.sha[0:8]) \(.commit.message | split("\n")[0]) (\(.commit.author.name))"')
      total=$(gh api "repos/$REPO/compare/$green...$sha" --jq .total_commits)
      since="Commits since the last green run (${green::8}), newest first ($total in all; up to 50 shown):"
    else
      commits='' since="No green run of ci on \`$branch\` yet."
    fi
    # shellcheck disable=SC2016 # Markdown backticks
    body=$(printf 'CI failed on `%s` at %s: %s\n\nFailing jobs:\n%s\n\n%s\n%s\n\nFix forward within minutes or revert (docs/development/releases.md). This issue closes itself when CI is green on `%s` again.\n' \
      "$branch" "${sha::8}" "$url" "${jobs:-"- (none reported)"}" "$since" "$commits" "$branch")
    if [ -n "$open" ]; then
      act "comment on #$open" gh issue comment "$open" --repo "$REPO" --body "$body"
    else
      [ -n "$DRY" ] || gh label create "$LABEL" --repo "$REPO" --color b60205 \
        --description "CI is failing on dev (opened and closed by dev-red.yml)" >/dev/null 2>&1 || true
      act "open an issue" gh issue create --repo "$REPO" --label "$LABEL" \
        --title "dev is red: ci failed at ${sha::8}" --body "$body"
    fi
    [ -z "$DRY" ] || printf '%s\n' "$body" ;;
  *) echo "nothing to do for $conclusion" ;;
esac
