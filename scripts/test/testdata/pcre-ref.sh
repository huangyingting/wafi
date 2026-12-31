#!/usr/bin/env bash
# A reference for the backtracking regex matcher (crates/wafi-modsec/src/
# pcre.rs): libpcre2-8's pcre2_match behind a small program, built into
# $WAFI_TEST_DATA/pcre-ref (default ~/wafi-work/testdata). Then:
#
#   WAFI_PCRE_REF=~/wafi-work/testdata/pcre-ref/pcre-ref \
#     cargo test --profile gate -p wafi-modsec --lib pcre
#   # more cases, other seeds: WAFI_PCRE_CASES=20000 WAFI_PCRE_SEED=7
#
# Needs a C compiler and libpcre2-dev. PCRE2's start-of-match
# optimisations and auto-possessification are turned off: they have bugs
# (10.42 misses matches such as /(?=ab)b{0,2}+a/ on "aab") that are not
# PCRE2's matching semantics, which are what the matcher follows.
set -euo pipefail
DATA=${WAFI_TEST_DATA:-$HOME/wafi-work/testdata}
OUT=$DATA/pcre-ref
mkdir -p "$OUT"
cat >"$OUT/main.c" <<'C'
/* Lines "<flags>\t<pattern hex>\t<subject hex>" (flags: i caseless,
 * m multiline, s dotall, e dollar_endonly) in; for each, "ERR" (compile
 * error), "NOMATCH", "LIMIT", "MERR" (other match error) or the groups
 * "s,e s,e ..." (-1,-1 unset) out. */
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include <stdio.h>
#include <string.h>
static size_t unhex(const char *h, unsigned char *out) {
  size_t n = 0;
  while (h[0] && h[1] && h[0] != '\t' && h[0] != '\n') {
    unsigned v;
    sscanf(h, "%2x", &v);
    out[n++] = (unsigned char)v;
    h += 2;
  }
  return n;
}
int main(void) {
  static char line[1 << 22];
  static unsigned char pat[1 << 20], sub[1 << 21];
  pcre2_match_context *mc = pcre2_match_context_create(NULL);
  pcre2_set_match_limit(mc, 10000000);
  while (fgets(line, sizeof line, stdin)) {
    char *t1 = strchr(line, '\t'), *t2 = t1 ? strchr(t1 + 1, '\t') : NULL;
    if (!t2) continue;
    uint32_t opt = PCRE2_NO_START_OPTIMIZE | PCRE2_NO_AUTO_POSSESS;
    for (char *f = line; f < t1; f++) {
      if (*f == 'i') opt |= PCRE2_CASELESS;
      if (*f == 'm') opt |= PCRE2_MULTILINE;
      if (*f == 's') opt |= PCRE2_DOTALL;
      if (*f == 'e') opt |= PCRE2_DOLLAR_ENDONLY;
    }
    size_t pl = unhex(t1 + 1, pat), sl = unhex(t2 + 1, sub);
    int en;
    PCRE2_SIZE eo;
    pcre2_code *re = pcre2_compile(pat, pl, opt, &en, &eo, NULL);
    if (!re) { puts("ERR"); fflush(stdout); continue; }
    pcre2_match_data *md = pcre2_match_data_create_from_pattern(re, NULL);
    int rc = pcre2_match(re, sub, sl, 0, 0, md, mc);
    if (rc == PCRE2_ERROR_NOMATCH) puts("NOMATCH");
    else if (rc == PCRE2_ERROR_MATCHLIMIT || rc == PCRE2_ERROR_HEAPLIMIT
             || rc == PCRE2_ERROR_DEPTHLIMIT) puts("LIMIT");
    else if (rc < 0) puts("MERR");
    else {
      uint32_t n = pcre2_get_ovector_count(md);
      PCRE2_SIZE *ov = pcre2_get_ovector_pointer(md);
      for (uint32_t i = 0; i < n; i++) {
        if (i) putchar(' ');
        if (i >= (uint32_t)rc || ov[2 * i] == PCRE2_UNSET) printf("-1,-1");
        else printf("%zu,%zu", ov[2 * i], ov[2 * i + 1]);
      }
      putchar('\n');
    }
    fflush(stdout);
    pcre2_match_data_free(md);
    pcre2_code_free(re);
  }
  return 0;
}
C
cc -O2 -o "$OUT/pcre-ref" "$OUT/main.c" -lpcre2-8
echo "built $OUT/pcre-ref"
