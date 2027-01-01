#!/usr/bin/env bash
# Build, check and publish WaFi's mirror of the external test suites: the
# public Hugging Face dataset huangyingting/wafi-testdata that
# scripts/test/testdata/fetch.sh downloads from by default.
#
#   scripts/test/testdata/mirror.sh --check   # does the pinned mirror equal upstream?
#   scripts/test/testdata/mirror.sh --stage DIR  # build the next revision into DIR only
#   scripts/test/testdata/mirror.sh [--tag vYYYY.MM.DD]  # publish a new revision
#
# Both start from the origins: fetch.sh --source upstream into an empty
# directory, every download checked against fetch.sh's upstream pins (Go and
# a C compiler are needed here, for Coraza's profiles and zstd's frames).
#
# --check then fetches the same suites from the mirror at the revision
# fetch.sh pins, into another empty directory, and compares the two trees
# byte for byte (symbolic links included). It uploads nothing.
#
# Publishing stages one directory per mirrored suite (its files, an
# UPSTREAM.md, and the upstream licence text where the suite ships none),
# a deterministic archive of each suite fetch.sh extracts
# (archives/<dir>.tar.gz), manifest.json with every file's SHA-256 and the
# dataset card (mirror-card.md); uploads them as one revision (logged in
# with `hf auth login`), tags it, writes the revision and the archives'
# SHA-256s into fetch.sh's mirror block, and then runs the --check
# comparison against the new revision. Commit fetch.sh afterwards.
#
# Only suites whose licence clearly allows redistribution are mirrored (the
# table below; docs/development/testing.md explains the choice); the others
# stay fetched from their origins.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
REPO=huangyingting/wafi-testdata
CHECK=""
KEEP=""
TAG=v$(date -u +%Y.%m.%d)
while (($#)); do
	case $1 in
	--check) CHECK=1; shift ;;
	--tag) TAG=${2:?--tag needs a name}; shift 2 ;;
	--stage) KEEP=${2:?--stage needs a directory}; shift 2 ;;
	*) echo "mirror.sh: unknown argument $1" >&2; exit 2 ;;
	esac
done

# directory|mirror|licence|licence file added (path URL SHA-256, repeated)|suite|home|note
# mirror: archive (fetch.sh downloads archives/<dir>.tar.gz), files (fetch.sh
# downloads <dir>/<file>), no (fetch.sh downloads from the origin).
TABLE=$(cat <<'T'
jsontestsuite|archive|MIT||JSONTestSuite|https://github.com/nst/JSONTestSuite|
modsecurity|archive|Apache-2.0||ModSecurity v3.0.19 unit and regression tests|https://github.com/owasp-modsecurity/ModSecurity|
modsecurity-v3.0.14|archive|Apache-2.0||ModSecurity v3.0.14 regression tests|https://github.com/owasp-modsecurity/ModSecurity|
secrules-language-tests|no|none stated||SecRules language tests (operators, transformations)|https://github.com/owasp-modsecurity/secrules-language-tests|The repository states no licence (its tests were converted from ModSecurity's Apache-2.0 tests), so it is not redistributed.
libinjection|archive|BSD-3-Clause||libinjection v4.0.2 tests and corpora|https://github.com/libinjection/libinjection|The corpora in data/ were collected from public sources by the libinjection project and are distributed with it under its licence (COPYING).
test262|archive|BSD-3-Clause||test262 RegExp syntax tests|https://github.com/tc39/test262|
maxmind-db|archive|Apache-2.0 OR MIT||MaxMind DB test databases|https://github.com/maxmind/MaxMind-DB|
yaml-test-suite|archive|MIT|LICENSE https://raw.githubusercontent.com/yaml/yaml-test-suite/da267a5c4782e7361e82889e76c0dc7df0e1e870/License c9562189164244554a69ab3f29d2d93ed9492c165723aaaa5fffc932cdbbfc85|YAML test suite, data release data-2022-01-17|https://github.com/yaml/yaml-test-suite|The data release carries no licence file; the repository's MIT licence (its main branch) is added as LICENSE.
html5lib-tests|archive|MIT||html5lib tokenizer tests|https://github.com/html5lib/html5lib-tests|
whatwg|files|CC-BY-4.0||WHATWG HTML named character references (entities.json)|https://html.spec.whatwg.org/multipage/named-characters.html|Copyright WHATWG (Apple, Google, Mozilla, Microsoft), licensed under the Creative Commons Attribution 4.0 International License (https://creativecommons.org/licenses/by/4.0/); unchanged.
wpt|files|BSD-3-Clause||web-platform-tests URL, IDNA and codec data|https://github.com/web-platform-tests/wpt|
rfc|files|IETF RFC copyright notices (verbatim copies allowed)||RFC 3492 (Punycode) and RFC 1321 (MD5)|https://www.rfc-editor.org/|Each RFC carries its own notice: RFC 3492's Full Copyright Statement allows copying it to others in full, RFC 1321 states that distribution of the memo is unlimited.
nist-cavp|archive|public domain (US Government work)||NIST CAVP SHA-1 byte-oriented test vectors|https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program|A work of the US Government (NIST), not subject to copyright in the United States.
hiredis|archive|BSD-3-Clause||hiredis reply-reader tests|https://github.com/redis/hiredis|
safetensors|archive|Apache-2.0||safetensors format sources|https://github.com/huggingface/safetensors|
json-schema-test-suite|archive|MIT||JSON Schema Test Suite|https://github.com/json-schema-org/JSON-Schema-Test-Suite|
ucd18|files|Unicode-3.0|LICENSE https://www.unicode.org/license.txt e7a93b009565cfce55919a381437ac4db883e9da2126fa28b91d12732bc53d96|Unicode 18.0.0 test data (normalisation, grapheme breaks, IDNA, confusables)|https://www.unicode.org/Public/18.0.0/|The Unicode License v3 is added as LICENSE.
crs-tests|archive|Apache-2.0||OWASP CRS v4.32.0 regression tests|https://github.com/coreruleset/coreruleset|
crs|archive|Apache-2.0||OWASP CRS v4.32.0 rules, setup and regression tests|https://github.com/coreruleset/coreruleset|crs-setup.conf is a copy of crs-setup.conf.example, as fetch.sh makes it.
zstd|archive|BSD-3-Clause||zstd v1.5.7 golden files and decodecorpus frames|https://github.com/facebook/zstd|zstd is dual-licensed BSD-3-Clause or GPL-2.0-only; the BSD licence it ships applies. decodecorpus/ holds the frames of zstd's own generator (tests/decodecorpus.c), built from the same source and run with seed 1 for 300 frames.
coraza|archive|Apache-2.0||Coraza v3.9.0 engine test profiles|https://github.com/corazawaf/coraza|profiles.json is Coraza's testing/engine profiles dumped as JSON by WaFi's coraza-profiles.sh from the pinned source, so that no Go toolchain is needed; testdata/ is Coraza's testing/testdata.
guard-eval|files|per file: Apache-2.0 or MIT; one set with no licence is not mirrored|lakera-pint-example/LICENSE https://raw.githubusercontent.com/lakeraai/pint-benchmark/0efab3f463eae9c823130d8faffb71b2e7c06e63/LICENSE 5968e9fe3dd27f519635cea1e55aaa638434252e0d896f2f856c2ba0c07a9167|Prompt-injection evaluation sets (test splits)||deepset/prompt-injections (Apache-2.0), rikka-snow/prompt-injection-multilingual (MIT), jackhhao/jailbreak-classification (Apache-2.0), Lakera/gandalf_ignore_instructions (MIT) and lakeraai/pint-benchmark's example file (MIT), as their cards and repositories state. xTRam1/safe-guard-prompt-injection states no licence and is fetched from its origin.
guard-model|no|Apache-2.0||The guard's prompt-injection model (protectai/deberta-v3-base-prompt-injection-v2)|https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2|Not re-hosted: fetched from its own repository at the revision crates/wafi-llm/src/guard/injection_model.rs pins.
T
)

WORK=$(mktemp -d "${TMPDIR:-/tmp}/wafi-mirror.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
UP=$WORK/upstream STAGE=${KEEP:-$WORK/stage}
if [[ -n $KEEP ]]; then
	rm -rf "$KEEP"
	UP=$KEEP.upstream
	rm -rf "$UP"
fi
mkdir -p "$STAGE/archives"
export WAFI_TESTDATA_LOG=$WORK/sources.tsv
: >"$WAFI_TESTDATA_LOG"

echo "mirror.sh: fetching from the origins into $UP"
WAFI_TEST_DATA=$UP "$HERE/fetch.sh" --source upstream
WAFI_TEST_DATA=$UP "$HERE/fetch.sh" --source upstream guard

# compare rev -> fetch.sh's suites and the guard set from the mirror at
# fetch.sh's revision, against the upstream fetch, byte for byte.
compare() {
	local got=$WORK/mirror bad=0 dir
	rm -rf "$got"
	WAFI_TESTDATA_LOG='' WAFI_TEST_DATA=$got "$HERE/fetch.sh"
	WAFI_TESTDATA_LOG='' WAFI_TEST_DATA=$got "$HERE/fetch.sh" guard
	for dir in "$UP"/*/; do
		dir=$(basename "$dir")
		if diff -r --no-dereference -x .pin "$UP/$dir" "$got/$dir" >"$WORK/diff" 2>&1 &&
			{ [[ ! -e $UP/$dir/.pin ]] || cmp -s "$UP/$dir/.pin" "$got/$dir/.pin"; }; then
			echo "mirror.sh: $dir: identical ($(find "$got/$dir" -type f ! -name .pin | wc -l) files)"
		else
			echo "mirror.sh: $dir: DIFFERS" >&2
			head -20 "$WORK/diff" >&2
			bad=1
		fi
	done
	return $bad
}

if [[ -n $CHECK ]]; then
	compare
	echo "mirror.sh: $REPO@$("$HERE/fetch.sh" --revision) equals upstream"
	exit 0
fi

# A deterministic archive of a directory as fetch.sh leaves it (no stamp):
# sorted names, no times, owners or umask in it.
pack() { # dir archive
	tar -C "$1" --sort=name --format=gnu --mtime=@0 --owner=0 --group=0 --numeric-owner \
		--mode='u=rwX,go=rX' --exclude=./.pin -cf - . | gzip -9n >"$2"
}

TABLE_FILE=$WORK/table
echo "$TABLE" >"$TABLE_FILE"
declare -A PINS=()
while IFS='|' read -r dir mode _ added _; do
	case $mode in
	archive)
		pack "$UP/$dir" "$STAGE/archives/$dir.tar.gz"
		PINS[$dir]=$(sha256sum "$STAGE/archives/$dir.tar.gz" | cut -c1-64)
		mkdir -p "$STAGE/$dir"
		# The browsable copy: regular files only (Hugging Face holds no links).
		tar -C "$UP/$dir" --exclude=./.pin -cf - . | tar -C "$STAGE/$dir" -xf -
		find "$STAGE/$dir" -type l -delete
		find "$STAGE/$dir" -type d -empty -delete
		;;
	files)
		# The files fetch.sh takes from the mirror (not those marked origin).
		awk -F'\t' -v d="$dir" '$1 == d && $2 == "file" { print $5 }' "$WAFI_TESTDATA_LOG" |
			while read -r f; do
				mkdir -p "$(dirname "$STAGE/$dir/$f")"
				cp "$UP/$dir/$f" "$STAGE/$dir/$f"
			done
		;;
	no) continue ;;
	*) echo "mirror.sh: bad mode $mode for $dir" >&2; exit 1 ;;
	esac
	# The upstream licence text, where the suite ships none.
	# shellcheck disable=SC2086 # path URL SHA-256, repeated
	set -- $added
	while (($#)); do
		mkdir -p "$(dirname "$STAGE/$dir/$1")"
		curl -sSfL --retry 3 -o "$STAGE/$dir/$1" "$2"
		if [[ $(sha256sum "$STAGE/$dir/$1" | cut -c1-64) != "$3" ]]; then
			echo "mirror.sh: $2 changed; check it and update its SHA-256 in the table" >&2
			exit 1
		fi
		shift 3
	done
done <"$TABLE_FILE"

GENERATOR="scripts/test/testdata/mirror.sh, huangyingting/wafi@$(git -C "$ROOT" rev-parse --short=12 HEAD)"
python3 -I "$HERE/mirror_card.py" "$STAGE" "$UP" "$TABLE_FILE" "$WAFI_TESTDATA_LOG" \
	"$HERE/mirror-card.md" "$GENERATOR"
if [[ -n $KEEP ]]; then
	echo "mirror.sh: staged in $STAGE (the upstream fetch in $UP)"
	exit 0
fi

# Upload: one revision replacing the last (the .gitattributes Hugging Face
# made with the repository is kept).
hf repos create "$REPO" --repo-type dataset --public --exist-ok >/dev/null
curl -sSfL -o "$STAGE/.gitattributes" "https://huggingface.co/datasets/$REPO/resolve/main/.gitattributes" ||
	rm -f "$STAGE/.gitattributes"
echo "mirror.sh: uploading $(find "$STAGE" -type f | wc -l) files, $(du -sh "$STAGE" | cut -f1)"
hf upload "$REPO" "$STAGE" . --repo-type dataset --delete '*' \
	--commit-message "Test suites as of huangyingting/wafi@$(git -C "$ROOT" rev-parse --short=12 HEAD)" >/dev/null
REV=$(curl -sSf "https://huggingface.co/api/datasets/$REPO/revision/main" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["sha"])')
hf repos tag create "$REPO" "$TAG" --repo-type dataset --revision "$REV" >/dev/null
echo "mirror.sh: $REPO@$REV, tagged $TAG"

# fetch.sh's mirror block: the revision and every archive's SHA-256.
{
	echo "# BEGIN mirror (written by mirror.sh)"
	echo "MIRROR_REPO=$REPO"
	echo "MIRROR_REV=$REV # $TAG"
	echo "declare -A MIRRORED=("
	for dir in $(printf '%s\n' "${!PINS[@]}" | sort); do
		printf '\t[%s]=%s\n' "$dir" "${PINS[$dir]}"
	done
	echo ")"
	echo "# END mirror"
} >"$WORK/block"
awk -v block="$WORK/block" '
	/^# BEGIN mirror/ { while ((getline l < block) > 0) print l; skip = 1; next }
	/^# END mirror/ { skip = 0; next }
	!skip' "$HERE/fetch.sh" >"$WORK/fetch.sh"
cat "$WORK/fetch.sh" >"$HERE/fetch.sh"

compare
echo "mirror.sh: fetch.sh now pins $REPO@$REV ($TAG); commit it"
