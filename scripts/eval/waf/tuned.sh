#!/usr/bin/env bash
# E11 (docs/benchmarks/evaluation.md): CRS as shipped against CRS as a typical API
# deployment tunes it, for wafi and nginx + ModSecurity: false positives and
# detection on BlazeHTTP (E7) and GoTestWAF (E2).
#
# The tuned profile is fixed in advance from CRS's documented settings, not
# from the test sets' false positives (that would fit the test): REST
# methods (PUT, PATCH, DELETE) allowed, and the content types APIs commonly
# send besides CRS's defaults (which already take every application/*+json):
# text/plain, application/x-ndjson, application/graphql. Not
# application/octet-stream: its bodies are not parsed, so allowing it would
# weaken inspection. The -tuned variants are made on the proxy machine
# here (idempotent), next to the -waf ones. Only the -tuned variants run
# (the -waf ones are the blazehttp and gotestwaf scenarios'); LEVELS="waf
# tuned" runs both, for a run without those scenarios.
# wafi also runs -tunedv3: the tuned profile with SecRequestBodyUnknownArgs
# Off, so a body no processor takes (text/plain, x-ndjson) fills no ARGS,
# as in libmodsecurity v3 (WaFi's default parses it, fail-closed).
#
#   RIG=n [OUT=dir] [LEVELS=tuned] tuned.sh [engine...]   (default: wafi nginx)
set -uo pipefail
source "$(dirname "$0")/../lib/env.sh"
ENGINES=("$@"); [ ${#ENGINES[@]} -eq 0 ] && ENGINES=(wafi nginx)
for engine in "${ENGINES[@]}"; do
  case $engine in wafi|nginx) ;; *) echo "tuned.sh: wafi or nginx, not $engine" >&2; exit 2 ;; esac
done
rig_up
TUNED="SecAction \"id:900007,phase:1,nolog,pass,setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS| |PUT| |PATCH| |DELETE|',setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json| |text/plain| |application/x-ndjson| |application/graphql|'\""
# nginx loads waf-tuned.conf (waf.conf with the profile before the CRS);
# wafi-gateway, which builds its WAF from the CRS itself, the profile alone
# as its [waf] before_crs (tuned.conf, and tunedv3.conf with
# SecRequestBodyUnknownArgs Off). Each variant is checked to load its
# profile: a substitution that matched nothing would run the -waf rules
# under the -tuned name.
printf -v make 'sudo sh -c %q' "set -e
awk -v t=$(printf %q "$TUNED") '/^Include .*crs-setup/ { print t } { print }' /etc/bench/waf.conf > /etc/bench/waf-tuned.conf
printf '%s\n' $(printf %q "$TUNED") > /etc/bench/tuned.conf
{ echo 'SecRequestBodyUnknownArgs Off'; cat /etc/bench/tuned.conf; } > /etc/bench/tunedv3.conf
sed 's|^before_crs = .*|before_crs = [\"/etc/bench/tuned.conf\"]|' /etc/bench/wafi-waf.toml > /etc/bench/wafi-tuned.toml
sed 's|^before_crs = .*|before_crs = [\"/etc/bench/tunedv3.conf\"]|' /etc/bench/wafi-waf.toml > /etc/bench/wafi-tunedv3.toml
sed 's|/etc/bench/waf.conf|/etc/bench/waf-tuned.conf|' /etc/bench/nginx-waf.conf > /etc/bench/nginx-tuned.conf
grep -q 900007 /etc/bench/waf-tuned.conf
grep -q /etc/bench/tuned.conf /etc/bench/wafi-tuned.toml
grep -q /etc/bench/tunedv3.conf /etc/bench/wafi-tunedv3.toml
grep -q /etc/bench/waf-tuned.conf /etc/bench/nginx-tuned.conf
wafi-gateway check --config /etc/bench/wafi-tuned.toml > /dev/null
wafi-gateway check --config /etc/bench/wafi-tunedv3.toml > /dev/null
nginx -t -c /etc/bench/nginx-tuned.conf 2> /dev/null"
ssh -n "$PROXY" "$make" || { echo "could not make the tuned variants" >&2; exit 1; }
LEVELS=${LEVELS:-tuned}
VARIANTS=()
for engine in "${ENGINES[@]}"; do
  levels=$LEVELS; [ "$engine" = wafi ] && levels="$LEVELS tunedv3"
  for level in $levels; do VARIANTS+=("$engine-$level"); done
  LEVELS=$levels "$EVAL/waf/blazehttp.sh" "$engine"
done
"$EVAL/waf/gotestwaf.sh" "${VARIANTS[@]}"
