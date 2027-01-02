#!/usr/bin/env bash
# The repository's GitHub settings as code (docs/development/releases.md,
# "Repository settings"): what the workflows and the branch model assume.
#
#   scripts/dev/github-settings.sh --dry-run   print the API calls (reads the current state)
#   scripts/dev/github-settings.sh --apply     make them
#   scripts/dev/github-settings.sh --labels    create or update the labels only
#
# Idempotent: rulesets are found by name and updated in place, labels
# created or updated (a label not listed here is left alone). Needs gh, logged in as an administrator of the
# repository (REPO, default huangyingting/wafi).
#
# - the default branch is dev (it must exist: rename security/review first);
# - pull requests are merged with merge commits only (no squash, no rebase),
#   auto-merge is allowed, head branches are not deleted after a merge (the
#   release pull request's head is dev itself);
# - workflows' token is read-only by default and may open pull requests
#   (prepare-release);
# - rulesets:
#   dev              no deletion, no force push; direct pushes allowed
#   main (releases)  no deletion, no force push; changes only by a pull
#                    request merged with a merge commit; the checks ci-ok
#                    and release-pr must pass (from GitHub Actions); the
#                    branch need not be up to date with main (main's merge
#                    commits are never on dev)
#   release tags     v* tags are never deleted or moved
#   retired branch names
#                    security/review cannot be created again (an old
#                    clone's push would bring the old name back)
#   Repository administrators may bypass dev, main and the tags (to
#   recover), as "enforce for admins: off" did in branch protection;
# - the issue labels (docs/development/issues.md), Dependabot's and
#   red-issues.yml's.
set -euo pipefail
REPO=${REPO:-huangyingting/wafi}
ONLY_LABELS=''
case ${1:-} in
  --dry-run) APPLY='' ;;
  --apply) APPLY=1 ;;
  --labels) APPLY=1 ONLY_LABELS=1 ;;
  *) echo "usage: $0 --dry-run | --apply | --labels" >&2; exit 2 ;;
esac
# GitHub Actions' app, the source of the required checks.
ACTIONS_APP=15368
# Bypass: the repository's administrators (role 5), always.
ADMINS='[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"always"}]'

# call <method> <path> [json body]: printed; made with --apply.
call() {
  local method=$1 path=$2 body=${3:-}
  echo "gh api -X $method repos/$REPO$path${body:+ --input - <<'EOF'}"
  [ -n "$body" ] && printf '%s\nEOF\n' "$body"
  if [ -n "$APPLY" ]; then
    if [ -n "$body" ]; then
      gh api -X "$method" "repos/$REPO$path" --input - <<<"$body" >/dev/null
    else
      gh api -X "$method" "repos/$REPO$path" >/dev/null
    fi
    echo "  ok"
  fi
}

# ruleset <name> <target> <include> <bypass> <rules>: created, or updated
# in place when one of that name exists.
ruleset() {
  local name=$1 target=$2 include=$3 bypass=$4 rules=$5 id body
  id=$(gh api "repos/$REPO/rulesets" --jq ".[] | select(.name == \"$name\") | .id" | head -1)
  body=$(printf '{"name":"%s","target":"%s","enforcement":"active","bypass_actors":%s,"conditions":{"ref_name":{"include":%s,"exclude":[]}},"rules":%s}' \
    "$name" "$target" "$bypass" "$include" "$rules")
  if [ -n "$id" ]; then
    call PUT "/rulesets/$id" "$body"
  else
    call POST "/rulesets" "$body"
  fi
}

# Labels (docs/development/issues.md says what each means): name, colour,
# description. Created, or updated to match.
labels() {
  local name color description
  while IFS='|' read -r name color description; do
    echo "gh label create '$name' --color $color --force"
    [ -z "$APPLY" ] ||
      gh label create "$name" --repo "$REPO" --color "$color" --description "$description" --force >/dev/null
  done <<'LABELS'
bug|d73a4a|Type: something behaves wrongly
enhancement|a2eeef|Type: a new capability, or a better one
performance|bfd4f2|Type: speed, memory or cost
documentation|0075ca|Type: documents only
task|cfd3d7|Type: maintenance, a measurement, a cleanup or a release step
P0|b60205|Priority: fix now (security defect, crash, data loss, dev red)
P1|d93f0b|Priority: next (a correctness bug or a real gap with a clear fix)
P2|fbca04|Priority: later
area/gateway|c5def5|wafi-core: proxying, upstreams, gRPC, cache, static files, plugins, configuration
area/http|c5def5|wafi-http: HTTP/1.1-3 codecs and drivers, router, WebSocket, SSE
area/edge|c5def5|TLS and ACME, edge and bot protection, rate limits, layer 4, XDP
area/waf|c5def5|WAF engine, CRS and rules
area/semantic|c5def5|Semantic and grammar engines
area/api|c5def5|API protection: contracts, BOLA, GraphQL and gRPC checks
area/auth|c5def5|Authentication and identity
area/llm|c5def5|LLM gateway and prompt-injection classifier
area/observability|c5def5|Logs, metrics, audit, admin API and console
area/eval|c5def5|Evaluation, benchmarks and datasets
area/infra|c5def5|CI, releases, build machines, scripts and test infrastructure
ready|0e8a16|Done means is clear; anyone may take it
in-progress|1d76db|Someone has it (see the latest comment)
blocked|e99695|Waits on an issue or a decision named in a comment
security|5319e7|Touches a security boundary; vulnerabilities go to private advisories, not issues
tracking|000000|An umbrella issue that lists others
dependencies|ededed|Dependabot's pull requests
dev-red|b60205|ci.yml is failing on dev (opened and closed by red-issues.yml)
nightly-red|d93f0b|nightly.yml is failing on dev (opened and closed by red-issues.yml)
LABELS
}

if [ -n "$ONLY_LABELS" ]; then
  labels
  exit 0
fi

echo "# $REPO, $(date -u +%Y-%m-%dT%H:%MZ), ${APPLY:+applying}${APPLY:-dry run}"
if ! gh api "repos/$REPO/branches/dev" >/dev/null 2>&1; then
  echo "# the branch dev does not exist yet: rename security/review to dev first" >&2
  [ -z "$APPLY" ] || exit 1
fi

# The repository: default branch, merge methods, auto-merge.
call PATCH "" '{"default_branch":"dev","allow_merge_commit":true,"allow_squash_merge":false,"allow_rebase_merge":false,"allow_auto_merge":true,"delete_branch_on_merge":false}'
# Workflows: a read-only token by default; may open pull requests.
call PUT "/actions/permissions/workflow" '{"default_workflow_permissions":"read","can_approve_pull_request_reviews":true}'

ruleset "dev" branch '["refs/heads/dev"]' "$ADMINS" \
  '[{"type":"deletion"},{"type":"non_fast_forward"}]'
ruleset "main (releases)" branch '["refs/heads/main"]' "$ADMINS" \
  "$(printf '[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"pull_request","parameters":{"required_approving_review_count":0,"dismiss_stale_reviews_on_push":false,"require_code_owner_review":false,"require_last_push_approval":false,"required_review_thread_resolution":false,"allowed_merge_methods":["merge"]}},{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":false,"do_not_enforce_on_create":false,"required_status_checks":[{"context":"ci-ok","integration_id":%s},{"context":"release-pr","integration_id":%s}]}}]' "$ACTIONS_APP" "$ACTIONS_APP")"
ruleset "release tags" tag '["refs/tags/v*"]' "$ADMINS" \
  '[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"update"}]'
ruleset "retired branch names" branch '["refs/heads/security/review"]' '[]' \
  '[{"type":"creation"}]'

labels
