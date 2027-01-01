#!/usr/bin/env bash
# Keeps one issue open while a workflow fails on dev
# (.github/workflows/red-issues.yml; docs/development/releases.md, "When dev
# or the nightly run is red"):
#
#   scripts/dev/red-issue.sh <run id> [--dry-run]
#
#   ci.yml       label dev-red      "dev is red"
#   nightly.yml  label nightly-red  "nightly is red"
#
# A failed run opens the workflow's issue, or comments on the one open:
# the run, its failing jobs, the commits since the workflow's last green run
# on the branch, and for the nightly run its artefacts (failing fuzz inputs,
# the WAF regression's verdicts) and the differential tests' seed. A
# successful run closes the issue with the run's link. A cancelled run
# changes nothing. --dry-run prints what it would do. Needs gh (GH_TOKEN
# with issues: write; actions and contents: read); REPO defaults to
# GITHUB_REPOSITORY.
set -euo pipefail
RUN=${1:?usage: red-issue.sh <run id> [--dry-run]}
DRY=''
[ "${2:-}" = --dry-run ] && DRY=1
REPO=${REPO:-${GITHUB_REPOSITORY:-huangyingting/wafi}}

# act <description> <command>...: made, or printed with --dry-run.
act() {
  local what=$1; shift
  if [ -n "$DRY" ]; then echo "would $what"; else "$@" >/dev/null; echo "$what"; fi
}

read -r conclusion sha branch path started url < <(gh api "repos/$REPO/actions/runs/$RUN" \
  --jq '"\(.conclusion) \(.head_sha) \(.head_branch) \(.path) \(.run_started_at) \(.html_url)"')
workflow=$(basename "$path")
case $workflow in
  ci.yml) LABEL=dev-red WHAT="dev is red" COLOR=b60205 ;;
  nightly.yml) LABEL=nightly-red WHAT="nightly is red" COLOR=d93f0b ;;
  *) echo "no issue for $workflow" >&2; exit 2 ;;
esac
open=$(gh issue list --repo "$REPO" --label "$LABEL" --state open --json number --jq '.[0].number // empty')
echo "$workflow run $RUN on $branch at ${sha::8}: $conclusion; open $LABEL issue: ${open:-none}"

case $conclusion in
  success)
    if [ -n "$open" ]; then
      act "comment on and close #$open" gh issue close "$open" --repo "$REPO" \
        --comment "Green again on \`$branch\` at ${sha::8}: $url"
    fi ;;
  failure | timed_out | startup_failure)
    failing=$(gh api "repos/$REPO/actions/runs/$RUN/jobs?per_page=100" \
      --jq '.jobs[] | select(.conclusion == "failure" or .conclusion == "timed_out") | "\(.name)\t\(.html_url)"')
    jobs=$(awk -F'\t' '{ printf "- [%s](%s)\n", $1, $2 }' <<<"$failing")
    green=$(gh api "repos/$REPO/actions/workflows/$workflow/runs?branch=$branch&status=success&per_page=1" \
      --jq '.workflow_runs[0].head_sha // empty')
    if [ -z "$green" ]; then
      commits='' since="No green run of $workflow on \`$branch\` yet."
    elif [ "$green" = "$sha" ]; then
      commits='' since="The last green run was on the same commit: the failure is not a new commit's."
    else
      total=$(gh api "repos/$REPO/compare/$green...$sha" --jq .total_commits)
      commits=$(gh api "repos/$REPO/compare/$green...$sha" \
        --jq '.commits | reverse | .[:50][] | "- \(.sha[0:8]) \(.commit.message | split("\n")[0]) (\(.commit.author.name))"')
      since="Commits since the last green run (${green::8}), newest first ($total in all; up to 50 shown):"
    fi
    extra=''
    if [ "$workflow" = nightly.yml ]; then
      artefacts=$(gh api "repos/$REPO/actions/runs/$RUN/artifacts?per_page=100" \
        --jq ".artifacts[] | \"- [\(.name)](https://github.com/$REPO/actions/runs/$RUN/artifacts/\(.id))\"")
      extra=$(printf '\nArtefacts (failing fuzz inputs are fuzz-failures-*):\n%s\n' "${artefacts:-"- (none)"}")
      # The differential tests' inputs are drawn from the run's date.
      if grep -q '^compare' <<<"$failing"; then
        # shellcheck disable=SC2016 # Markdown backticks
        extra+=$(printf '\n\nRerun the differential tests with `COMPARE_SEED=%s COMPARE_SCALE=20` (tools/compare).\n' \
          "$(date -u -d "$started" +%Y%m%d)")
      fi
    fi
    # shellcheck disable=SC2016 # Markdown backticks
    body=$(printf '%s failed on `%s` at %s: %s\n\nFailing jobs:\n%s\n%s\n\n%s\n%s\n\nFix forward or revert (docs/development/releases.md). This issue closes itself when %s is green on `%s` again.\n' \
      "$workflow" "$branch" "${sha::8}" "$url" "${jobs:-"- (none reported)"}" "$extra" "$since" "$commits" "$workflow" "$branch")
    if [ -n "$open" ]; then
      act "comment on #$open" gh issue comment "$open" --repo "$REPO" --body "$body"
    else
      [ -n "$DRY" ] || gh label create "$LABEL" --repo "$REPO" --color "$COLOR" \
        --description "$workflow is failing on dev (opened and closed by red-issues.yml)" >/dev/null 2>&1 || true
      act "open an issue" gh issue create --repo "$REPO" --label "$LABEL" \
        --title "$WHAT: $workflow failed at ${sha::8}" --body "$body"
    fi
    [ -z "$DRY" ] || printf '%s\n' "$body" ;;
  *) echo "nothing to do for $conclusion" ;;
esac
