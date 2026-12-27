#!/usr/bin/env python3
"""wrk scripts (one per request of scripts/bench/waf-compare/fixtures.json)
for the proxy comparison's WAF runs, into the directory given."""
import json, os, sys

here = os.path.dirname(os.path.abspath(__file__))
out = sys.argv[1]
os.makedirs(out, exist_ok=True)
lua_str = lambda s: json.dumps(s)  # a JSON string is a valid Lua string here
for f in json.load(open(os.path.join(here, '..', 'waf-compare', 'fixtures.json'))):
    headers = f.get('headers', {})
    pairs = headers.items() if isinstance(headers, dict) else headers
    lines = [f'wrk.method = {lua_str(f["method"])}', f'wrk.path = {lua_str(f["uri"])}']
    for k, v in pairs:
        if k.lower() not in ('host', 'content-length'):
            lines.append(f'wrk.headers[{lua_str(k)}] = {lua_str(v)}')
    if f.get('body'):
        lines.append(f'wrk.body = {lua_str(f["body"])}')
    open(os.path.join(out, f['name'] + '.lua'), 'w').write('\n'.join(lines) + '\n')
    print(f['name'])
