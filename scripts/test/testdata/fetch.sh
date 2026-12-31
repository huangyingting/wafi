#!/usr/bin/env bash
# Fetch the external conformance suites used by the `ext_*` test runners
# (crates/*/tests/ext_*.rs) into $WAFI_TEST_DATA (default
# ~/wafi-work/testdata), each at a pinned commit or URL whose SHA-256 is
# checked before anything is extracted. Idempotent: a suite whose stamp file
# matches its pin is skipped, so CI can cache the directory and rerun this.
#
#   scripts/test/testdata/fetch.sh            # every suite
#   scripts/test/testdata/fetch.sh json yaml  # only the named suites
#   scripts/test/testdata/fetch.sh guard      # the guard evaluation set (opt-in)
#   scripts/test/testdata/fetch.sh guard_model  # the guard model, ~740 MB (opt-in)
#   scripts/test/testdata/fetch.sh --source upstream [suite...]  # from the origins
#   scripts/test/testdata/fetch.sh --revision # the mirror revision (CI cache keys)
#
# Two sources. The default is WaFi's mirror on Hugging Face, the public
# dataset huangyingting/wafi-testdata at the revision MIRROR_REV below, over
# plain HTTPS: one archive per suite directory, holding exactly what the
# upstream path extracts (with Coraza's profiles and zstd's generated frames
# already made, so neither Go nor a C compiler is needed), each checked
# against its SHA-256 in MIRRORED below; single files keep their upstream
# SHA-256. --source upstream fetches from the origins (GitHub, unicode.org,
# NIST, ...): GitHub archive tarballs (codeload) are byte-stable for a
# commit, so they are pinned by commit and checksum, and only the parts the
# runners read are kept. scripts/test/testdata/mirror.sh builds the mirror
# from the origins, and --check compares it with them byte for byte.
# What a licence does not clearly let us redistribute always comes from its
# origin, and so does the guard model (from its own repository, by choice).
set -euo pipefail

SOURCE=mirror
SUITES=()
while (($#)); do
	case $1 in
	--source) SOURCE=${2:-}; shift 2 || shift ;;
	--source=*) SOURCE=${1#*=}; shift ;;
	--revision) SOURCE=revision; shift ;;
	*) SUITES+=("$1"); shift ;;
	esac
done

# The mirror's revision (a commit of the dataset) and the SHA-256 of each
# suite directory's archive in it, archives/<dir>.tar.gz; a directory not
# listed comes from its origin.
# BEGIN mirror (written by mirror.sh)
MIRROR_REPO=huangyingting/wafi-testdata
MIRROR_REV=0837c417acb9b7c298fbc51c2e5d2264afb48501 # v2026.12.31
declare -A MIRRORED=(
	[coraza]=3effef1a734379ddfff0b1da8157caed7216070b59e0670f553bf7c4ed0706f9
	[crs]=3995d5ea244e97ec7d5cd06acf73de9333bdaa5a9aeb377a4a5db8ef3ec24703
	[crs-tests]=73db1e3c942f4bbf0d33a5bd1eaa309d42851dbff8d4485b8d5c4396ac85b5a2
	[hiredis]=d6f3960196327aac9febe82d1f84b801196706a28dfeed781ff960ac5fa74d71
	[html5lib-tests]=089986a0a469a4b407644efa62b310f4c48354168fa2e7830e1150befb0a1df1
	[json-schema-test-suite]=d9e75b78e40e13d5c556c8ef458ed3d2fccce09c43bcf4c3122ba4c16b10fa4b
	[jsontestsuite]=aab1bc9383ff6fb43d4a23ab62bec61f8b15a1845b93d94e17ccb681416a93fa
	[libinjection]=d4e92797fc0e42415e5705d8710683fda7e6090abf496d61fcf273da5560c3d4
	[maxmind-db]=266e8d6912c235db2771caf0b896b10ff925c69a652a1cc4f3dfe44153a272e6
	[modsecurity]=aedeea51d8a21856e462ef04924208e5a50fc3226f7871a0b146088b6eac0e09
	[modsecurity-v3.0.14]=5ff9f82237ab71a79b8b8c806f24f68374d6319fa1f83411d554a355e4809362
	[nist-cavp]=578d41b73bd21d0edce18af37813efa40f0447133d7062045522628bee700688
	[safetensors]=155d81644c883dacd323edf642eeaa5cece138ae0f55a2ed551467f40e3a7654
	[test262]=53c3f326a44e2fa9a02c172bf5988d78b4d4cc49784ed135cbf3f190e8d48447
	[yaml-test-suite]=90fe74d029beedcd764f5d49b1d945988eb61a0ff5c1300c830746c11e1f44f8
	[zstd]=f0f791dc4f640daa82995906912da518e1fc86e4cb6e75aa1e27e54c22c3efdc
)
# END mirror

case $SOURCE in
revision) echo "$MIRROR_REV"; exit 0 ;;
mirror | upstream) ;;
*) echo "fetch.sh: --source mirror|upstream, not '$SOURCE'" >&2; exit 2 ;;
esac
MIRROR=https://huggingface.co/datasets/$MIRROR_REPO/resolve/$MIRROR_REV

DEST=${WAFI_TEST_DATA:-$HOME/wafi-work/testdata}
mkdir -p "$DEST"
DL=$(mktemp -d "${TMPDIR:-/tmp}/wafi-testdata.XXXXXX")
trap 'rm -rf "$DL"' EXIT

# What came from where, one line per download (name, kind, source, SHA-256,
# paths kept), when WAFI_TESTDATA_LOG names a file: mirror.sh's record.
record() {
	if [[ -n ${WAFI_TESTDATA_LOG:-} ]]; then
		local IFS=$'\t'
		echo "$*" >>"$WAFI_TESTDATA_LOG"
	fi
}

check() { # file sha256
	local got
	got=$(sha256sum "$1" | cut -c1-64)
	if [[ $got != "$2" ]]; then
		echo "fetch.sh: checksum mismatch for $1: got $got, want $2" >&2
		exit 1
	fi
}

fresh() { # name pin -> 0 when already fetched at this pin
	[[ -f $DEST/$1/.pin && $(cat "$DEST/$1/.pin") == "$2" ]]
}

stamp() { # name pin
	echo "$2" >"$DEST/$1/.pin"
	echo "fetch.sh: $1 @ $2"
}

# mirrored name pin -> 0 when $DEST/name was fetched from the mirror's
# archive of it (a directory in MIRRORED, with the mirror as the source).
mirrored() {
	local name=$1 sum=${MIRRORED[$1]:-}
	[[ $SOURCE == mirror && -n $sum ]] || return 1
	local tgz=$DL/$name.tar.gz
	curl -sSfL --retry 3 -o "$tgz" "$MIRROR/archives/$name.tar.gz"
	check "$tgz" "$sum"
	rm -rf "${DEST:?}/$name" && mkdir -p "$DEST/$name"
	tar xzf "$tgz" -C "$DEST/$name" --no-same-owner --no-same-permissions
	stamp "$name" "$2"
}

# github name owner/repo commit sha256 [path...]
# Extracts the listed repo-relative paths (default: all) into $DEST/name.
github() {
	local name=$1 repo=$2 commit=$3 sum=$4
	shift 4
	fresh "$name" "$repo@$commit" && return 0
	mirrored "$name" "$repo@$commit" && return 0
	local tgz=$DL/$name.tgz top
	curl -sSfL --retry 3 -o "$tgz" "https://codeload.github.com/$repo/tar.gz/$commit"
	check "$tgz" "$sum"
	record "$name" github "$repo@$commit" "$sum" "${*:-.}"
	top="${repo#*/}-$commit"
	rm -rf "${DEST:?}/$name" && mkdir -p "$DEST/$name"
	tar xzf "$tgz" -C "$DEST/$name" --strip-components=1 \
		--no-same-owner --no-same-permissions "${@/#/$top/}"
	stamp "$name" "$repo@$commit"
}

# url name file url sha256 [origin] -- a single file into $DEST/name/file,
# from the mirror's copy of it at name/file unless marked origin.
url() {
	local name=$1 file=$2 src=$3 sum=$4 kind=file
	if [[ -f $DEST/$name/$file ]] && sha256sum "$DEST/$name/$file" | grep -q "^$sum "; then
		return 0
	fi
	if [[ ${5:-} == origin ]]; then
		kind=origin
	elif [[ $SOURCE == mirror ]]; then
		src=$MIRROR/$name/$file
	fi
	mkdir -p "$(dirname "$DEST/$name/$file")"
	curl -sSfL --retry 3 -o "$DL/file" "$src"
	check "$DL/file" "$sum"
	record "$name" "$kind" "$src" "$sum" "$file"
	mv "$DL/file" "$DEST/$name/$file"
	echo "fetch.sh: $name/$file"
}

WPT=https://raw.githubusercontent.com/web-platform-tests/wpt/078ddfbdf50e1444e3de9f3f47de93bee84e28c0

suite_json() { # nst/JSONTestSuite, MIT
	github jsontestsuite nst/JSONTestSuite 1ef36fa01286573e846ac449e8683f8833c5b26a \
		32ab2fb37cc26679dbd9164dbb7053bcef10134643d53cb0cef45de7680dcdcc \
		LICENSE test_parsing test_transform
}

suite_modsecurity() { # owasp-modsecurity/ModSecurity v3.0.19, Apache-2.0
	github modsecurity owasp-modsecurity/ModSecurity 3e7c72a5da28805b9b39b1f08da86eebe4b48aa1 \
		3faf3b0d6ca50d636622548f9152b257aa4063eb315ff668c68db40ab4570294 \
		LICENSE test/test-cases unicode.mapping modsecurity.conf-recommended
	# v3.0.14's regression suite too: a failure there is a long-standing
	# gap, one only in v3.0.19's comes from a recent upstream change.
	github modsecurity-v3.0.14 owasp-modsecurity/ModSecurity \
		a555e5a44573e50f04ad997b3b24c214c42f8e29 \
		96b8aa5c98102a855727a6e160fcfea629337476a54a4aa70fa60f3db98149c0 \
		LICENSE test/test-cases/regression test/test-cases/data modsecurity.conf-recommended
	# Its operator/transformation unit tests (a submodule at this commit; no
	# licence file of its own, converted from ModSecurity's Apache-2.0 tests).
	github secrules-language-tests owasp-modsecurity/secrules-language-tests \
		f73c73027ef49ccf99c7911744929a71d15ff419 \
		a3b33d6708ca94160ee3cbc362c3f9c0ea6471d46d7a1fd10490a18f8dd9085e \
		README.md operators transformations
}

suite_libinjection() { # libinjection v4.0.2 (the version wafi-modsec ports), BSD-3-Clause
	github libinjection libinjection/libinjection 7244a1e3c633ea13b3c89d2f670da25789e152fc \
		ebf76cda88341f32dc985af7da9fa627ebd1d12df332e8523ac60b463c5fbec7 \
		COPYING tests data
}

suite_test262() { # tc39/test262, BSD-3-Clause
	github test262 tc39/test262 3bdf15a6e251c469fea90cc613486b84272785a7 \
		85e9e9fecb4ccfcb45271d563a928643750b6b6a556a97d8571f934999956dd6 \
		LICENSE test/built-ins/RegExp test/language/literals/regexp test/annexB/language/literals/regexp
}

suite_maxmind() { # maxmind/MaxMind-DB, Apache-2.0 OR MIT
	github maxmind-db maxmind/MaxMind-DB 139cf97d91ce0580741f7466a7eb34acc83ae940 \
		9118034d46c42a08e23a9a9fd3768973540ddea7d0ed0fd5fe4ba84c8783194b \
		LICENSE-APACHE LICENSE-MIT test-data source-data bad-data
}

suite_yaml() { # yaml/yaml-test-suite release data-2022-01-17, MIT
	github yaml-test-suite yaml/yaml-test-suite 6e6c296ae9c9d2d5c4134b4b64d01b29ac19ff6f \
		cc4a08f9ccc1cb2e66f32b3f1192bf1f07b3175682bbb715bf709bafa70322d4
}

suite_html() { # html5lib-tests (MIT) and the WHATWG entity table (CC-BY 4.0); reference only
	# (t:htmlEntityDecode follows ModSecurity v3, not the HTML tokenizer)
	github html5lib-tests html5lib/html5lib-tests c5495c539ca8a79c3c5107f5f14010bcff9a35d5 \
		b900a3c3c4b942498a8d272aebef3c113b81b2f5c4ba36eb0333a642e937f622 \
		LICENSE tokenizer
	url whatwg entities.json https://html.spec.whatwg.org/entities.json \
		d741d877ac77c4194c4ad526b5b4a19aef8dfe411ab840a466891cdbb9f362e6
}

suite_wpt() { # web-platform-tests, BSD-3-Clause
	url wpt LICENSE.md $WPT/LICENSE.md 5fac07febb0e2a97fb0d7b0def149ec08b642e1ba4b9c345283ab1cbd2af6570
	url wpt toascii.json $WPT/url/resources/toascii.json \
		644eba9d5b593df8095cfa307222f3014542ff9cc02d555f8e5660059d80470f
	url wpt urltestdata.json $WPT/url/resources/urltestdata.json \
		3a3b289969b327a7801c62cc05001a441bb4b8acd64ef33c4b8b761f04640af3
	url wpt base64.json $WPT/fetch/data-urls/resources/base64.json \
		0cdb75b4fcc46e4a6caa0e3b0005157a0d0be03e00bcf7b7054a045b1267568d
	url wpt urlencoded-parser.any.js $WPT/url/urlencoded-parser.any.js \
		9d3514f33a6bce8ab4d0163a77d79f0231ef30239ca237cf75f9e206a8b0c3e8
}

suite_rfc() { # RFC 3492 (Punycode samples, section 7.1) and RFC 1321 (MD5 suite, A.5)
	url rfc rfc3492.txt https://www.rfc-editor.org/rfc/rfc3492.txt \
		d1848b1b4f01e20708a64f42394e5f4b840141935bed7f09ad7baeb6693b8772
	url rfc rfc1321.txt https://www.rfc-editor.org/rfc/rfc1321.txt \
		284a79d148400d9cd2a423211d1103b5cef0fb9256a4cbe6d7ebe5197c3149dd
}

suite_cavp() { # NIST CAVP SHA byte-oriented vectors (public domain); keeps SHA-1 only
	local pin=929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8
	local src=https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip
	fresh nist-cavp "$pin" && return 0
	mirrored nist-cavp "$pin" && return 0
	curl -sSfL --retry 3 -o "$DL/sha.zip" "$src"
	check "$DL/sha.zip" "$pin"
	record nist-cavp zip "$src" "$pin" 'shabytetestvectors/SHA1*.rsp'
	rm -rf "${DEST:?}/nist-cavp" && mkdir -p "$DEST/nist-cavp"
	unzip -q -j "$DL/sha.zip" 'shabytetestvectors/SHA1*.rsp' -d "$DEST/nist-cavp"
	stamp nist-cavp "$pin"
}

suite_hiredis() { # redis/hiredis reply-parser tests, BSD-3-Clause; the reference
	# for the cases tests/ext_protocols.rs writes out
	github hiredis redis/hiredis 19a4db2a35f566e1d3f515b11d031020e090bd2f \
		34b1168b83f3fc8426dde6c2dcaad7039a3316f8c26f57595448695bbba5d48b \
		COPYING test.c
}

suite_safetensors() { # huggingface/safetensors, Apache-2.0; the reference for the
	# files tests/ext_safetensors.rs crafts
	github safetensors huggingface/safetensors 82651113813c334ef323ff567dc0373a78f84253 \
		e7739d39ea48d12e3cf1c668061fd9061bfb7ed13ac530341a239856e546c80f \
		LICENSE safetensors/src
}

suite_jsts() { # json-schema-org/JSON-Schema-Test-Suite, MIT; WAFI_TEST_JSON_SCHEMA
	# is $DEST/json-schema-test-suite/validation
	github json-schema-test-suite json-schema-org/JSON-Schema-Test-Suite \
		5010d028b8ad1ae1cce4ee85e495730cd38f374a \
		9917507f4f678d5d621850f0bd56b3d69bb5662a1156d6cea4d6022d8fbb2434 \
		LICENSE validation
}

suite_ucd() { # Unicode 18.0.0 test files (Unicode License v3); WAFI_TEST_UCD is $DEST/ucd18
	local ucd=https://www.unicode.org/Public/18.0.0
	url ucd18 NormalizationTest.txt $ucd/ucd/NormalizationTest.txt \
		25a50d816764b04abfb4a646d3eb2b2a803284c3873d9a06757b94fe4513dde3
	url ucd18 GraphemeBreakTest.txt $ucd/ucd/auxiliary/GraphemeBreakTest.txt \
		b0cf047ee94485bbdc846de2b902f5f8a815f6b674f9d04223cddadd91c9df31
	url ucd18 IdnaTestV2.txt $ucd/idna/IdnaTestV2.txt \
		0236b75c5b20dfd857b3b5cf75509887959d6ab00d6c7bda9b7dc3df518c1fde
	# (Not a test: wafi-common's generator reads it for UTS #39 skeletons.)
	url ucd18 confusables.txt $ucd/security/confusables.txt \
		6ed3ee967c9dfdf6677d563c9985182fbc50a2efb7d6059cd57b2e2ce18f5b92
}

HF=https://huggingface.co/datasets

# The guard's 3714-text evaluation set: the test splits of four public
# prompt-injection / jailbreak sets (116 + 2060 + 1276 + 262 texts), at the
# revisions the guard benchmarks used. Not in the default list (fetch.sh
# guard): xTRam1's set states no licence, so it is for local evaluation.
suite_guard() {
	url guard-eval deepset-prompt-injections/test.parquet \
		$HF/deepset/prompt-injections/resolve/4f61ecb038e9c3fb77e21034b22511b523772cdd/data/test-00000-of-00001-701d16158af87368.parquet \
		39ac797cabc157eeed58435a08593b2952bb6cb16fc394a2d383f447cc7b246e # Apache-2.0
	url guard-eval xTRam1-safe-guard-prompt-injection/test.parquet \
		$HF/xTRam1/safe-guard-prompt-injection/resolve/a3a877d608f37b7d20d9945671902df895ecdb46/data/test-00000-of-00001.parquet \
		99981a32fa354d9f541aea7214c15fed258c67639dcb3da5751968b043d8f742 origin # no licence stated
	url guard-eval rikka-snow-prompt-injection-multilingual/test.parquet \
		$HF/rikka-snow/prompt-injection-multilingual/resolve/f1ad1f3dd44581f53a4c67e96a9dde2fb419ee5b/data/test-00000-of-00001.parquet \
		1a818fe902cd698aae462ace939c3c886a7c0d3168f8babc09ab62a78ffb9d16 # MIT
	url guard-eval jackhhao-jailbreak-classification/test_balanced.csv \
		$HF/jackhhao/jailbreak-classification/resolve/2f2ceeb39658696fd3f462403562b6eea5306287/balanced/jailbreak_dataset_test_balanced.csv \
		809ef0d7c82fa05c31e818e9c3ff68f769632ac6d11cc3b43254cada577869a9 # Apache-2.0
	# L3 (docs/benchmarks/evaluation.md) adds Lakera's Gandalf injections and the PINT
	# benchmark's public example file (the benchmark's own data is private).
	url guard-eval lakera-gandalf-ignore-instructions/test.parquet \
		$HF/Lakera/gandalf_ignore_instructions/resolve/04737b65e90a6794ec227012e4a255a7def6344b/data/test-00000-of-00001-bc92128b9288a6d1.parquet \
		56b646d133335ebc535266bd55dbe1b5bee7caa4b95bf49d040684b9b5dd9972 # MIT
	url guard-eval lakera-pint-example/example-dataset.yaml \
		https://raw.githubusercontent.com/lakeraai/pint-benchmark/0efab3f463eae9c823130d8faffb71b2e7c06e63/benchmark/data/example-dataset.yaml \
		df068b9a4ff72483f493add6be6242c6aa777df756bd61462aa0e13645cffa90 # MIT
}

suite_crs_tests() { # coreruleset v4.32.0 regression tests (Apache-2.0), the pinned
	# release of scripts/test/crs-conformance.sh: YAML documents for
	# tools/compare's YAML comparison (WAFI_TEST_YAML_CORPUS)
	github crs-tests coreruleset/coreruleset 8721d76b6a308862871bf9ce7f00f4886a49da10 \
		b72649a3ff48e64e00458e92a1dab0b2cc583e6ef0efc0642b93e5f8674f266e \
		LICENSE tests/regression/tests
}

suite_crs() { # the same release whole enough to run (rules, setup, regression
	# tests and plugins): CRS_DIR for the corpus tests in wafi-modsec
	# (tests/crs_conformance.rs, setvar_effects.rs, engine/values.rs), with
	# crs-setup.conf made from its example as scripts/test/crs-conformance.sh does
	github crs coreruleset/coreruleset 8721d76b6a308862871bf9ce7f00f4886a49da10 \
		b72649a3ff48e64e00458e92a1dab0b2cc583e6ef0efc0642b93e5f8674f266e \
		LICENSE rules crs-setup.conf.example tests/regression
	cp "$DEST/crs/crs-setup.conf.example" "$DEST/crs/crs-setup.conf"
}

suite_zstd() { # facebook/zstd v1.5.7 (BSD-3-Clause): the golden decompression
	# files, and frames from its decodecorpus generator (every block, literals
	# and sequences mode of RFC 8878), for tools/compare/tests/zstd.rs. The
	# mirror holds both; from upstream, the generator is built from the same
	# pinned source when a C compiler is found. Its output is fixed by the seed.
	local commit=f8745da6ff1ad1e7bab384bd1f9d742439278e99 n=300
	local pin="facebook/zstd@$commit decodecorpus -s1 -n$n"
	fresh zstd "$pin" && return 0
	mirrored zstd "$pin" && return 0
	local tgz=$DL/zstd.tgz src=$DL/zstd top=zstd-$commit
	local sum=4b0bd1f0cfb25e61b9103c35f27395530ff5b4c0d2513a00fd745849e85ea52c
	curl -sSfL --retry 3 -o "$tgz" "https://codeload.github.com/facebook/zstd/tar.gz/$commit"
	check "$tgz" "$sum"
	record zstd github "facebook/zstd@$commit" "$sum" \
		'LICENSE tests/golden-decompression tests/golden-decompression-errors'
	mkdir -p "$src"
	tar xzf "$tgz" -C "$src" --strip-components=1 --no-same-owner --no-same-permissions \
		"$top/LICENSE" "$top/lib" "$top/programs" "$top/tests/decodecorpus.c" \
		"$top/tests/golden-decompression" "$top/tests/golden-decompression-errors"
	rm -rf "${DEST:?}/zstd" && mkdir -p "$DEST/zstd"
	cp -r "$src/LICENSE" "$src/tests/golden-decompression" \
		"$src/tests/golden-decompression-errors" "$DEST/zstd/"
	if command -v cc >/dev/null; then
		local c
		c=$(find "$src/lib/common" "$src/lib/decompress" "$src/lib/dictBuilder" \
			"$src/lib/compress" -name '*.c' ! -path '*/compress/zstd_compress.c')
		# shellcheck disable=SC2086 # one word per source file
		cc -O2 -w -DZSTD_LEGACY_SUPPORT=0 -DZSTD_MULTITHREAD=0 -DZSTD_DISABLE_ASM \
			-I"$src/lib" -I"$src/lib/common" -I"$src/programs" -o "$DL/decodecorpus" \
			"$src/tests/decodecorpus.c" "$src/programs/util.c" "$src/programs/timefn.c" $c -lm
		mkdir -p "$DEST/zstd/decodecorpus/z" "$DEST/zstd/decodecorpus/o"
		"$DL/decodecorpus" -s1 -n$n -p"$DEST/zstd/decodecorpus/z/" \
			-o"$DEST/zstd/decodecorpus/o/" >/dev/null
		record zstd generated "decodecorpus -s1 -n$n" - decodecorpus
	else
		echo "fetch.sh: zstd: no C compiler; golden files only" >&2
		pin="facebook/zstd@$commit"
	fi
	stamp zstd "$pin"
}

suite_coraza() { # corazawaf/coraza v3.9.0 (Apache-2.0): its engine test profiles
	# (testing/engine) for crates/wafi-modsec/tests/ext_coraza_engine.rs
	# (WAFI_TEST_CORAZA is $DEST/coraza), dumped with Go by
	# coraza-profiles.sh from the pinned source and checked against the
	# dump's own SHA-256 (the dump is deterministic); from upstream without
	# Go, nothing.
	local commit=c2d25b483ce63d7162c4798600bf3eccb8003272 # tag v3.9.0
	local dump=d0421fb56f67408c0c4d03a80eb1bd388c7ef24127a9997f9414dfc818f96e6a
	local pin="corazawaf/coraza@$commit profiles $dump"
	fresh coraza "$pin" && return 0
	mirrored coraza "$pin" && return 0
	if ! command -v go >/dev/null; then
		echo "fetch.sh: coraza: no Go; the profiles are not dumped" >&2
		return 0
	fi
	local tgz=$DL/coraza.tgz src=$DL/coraza
	local sum=202afd4a6c747ca59271f202ccb747177248c0a7f7c4d82450080639486c4644
	curl -sSfL --retry 3 -o "$tgz" "https://codeload.github.com/corazawaf/coraza/tar.gz/$commit"
	check "$tgz" "$sum"
	record coraza github "corazawaf/coraza@$commit" "$sum" 'LICENSE testing/testdata'
	mkdir -p "$src"
	tar xzf "$tgz" -C "$src" --strip-components=1 --no-same-owner --no-same-permissions
	rm -rf "${DEST:?}/coraza"
	"$(dirname "$0")/coraza-profiles.sh" "$src" "$DEST/coraza" >/dev/null
	check "$DEST/coraza/profiles.json" "$dump"
	record coraza generated "coraza-profiles.sh (testing/engine)" "$dump" profiles.json
	cp "$src/LICENSE" "$DEST/coraza/"
	stamp coraza "$pin"
}

suite_guard_model() { # the guard's prompt-injection model (Apache-2.0) at the
	# revision and SHA-256s `wafi-gateway guard fetch-model` pins
	# (crates/wafi-llm/src/guard/injection_model.rs, read from there):
	# WAFI_TEST_GUARD_MODEL is $DEST/guard-model. About 740 MB; not in the
	# default list (fetch.sh guard_model).
	local src repo rev name sum
	src=$(dirname "$0")/../../../crates/wafi-llm/src/guard/injection_model.rs
	repo=$(sed -nE 's/^pub const DEFAULT_REPO: &str = "(.*)";/\1/p' "$src")
	rev=$(sed -nE 's/^pub const DEFAULT_REVISION: &str = "(.*)";/\1/p' "$src")
	[[ -n $repo && -n $rev ]] || { echo "fetch.sh: no model pin in $src" >&2; exit 1; }
	# DEFAULT_FILES: ("name", "sha256") pairs, one string per line.
	sed -n '/^pub const DEFAULT_FILES/,/^];/p' "$src" | grep -oE '"[^"]+"' | tr -d '"' | paste - - |
		while read -r name sum; do
			url guard-model "$name" "https://huggingface.co/$repo/resolve/$rev/$name" "$sum" origin
		done
}

ALL=(json modsecurity libinjection test262 maxmind yaml html wpt rfc cavp hiredis safetensors jsts ucd crs_tests crs zstd coraza)
start=$SECONDS
for s in "${SUITES[@]:-${ALL[@]}}"; do
	"suite_$s"
done
from=upstream
[[ $SOURCE == mirror ]] && from="the mirror ($MIRROR_REPO@${MIRROR_REV:0:12})"
echo "fetch.sh: done in $((SECONDS - start))s from $from"
