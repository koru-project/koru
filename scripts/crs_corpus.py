#!/usr/bin/env python3
"""Turn the OWASP CRS regression tests into a corpus for `koru bench`.

    uv run --with pyyaml scripts/crs_corpus.py <coreruleset checkout> <out dir>

Writes one raw request per test stage to <out>/pl<N>/<family>/<rule>-<test>.black
(the rule is expected to fire) or .white (the rule must not fire). A .white
sample is not necessarily harmless: it only says that one rule stays quiet, so
flagged .white files are leads to read, not a false-positive rate.
"""
import base64, glob, os, re, sys
import yaml

src, out = sys.argv[1], sys.argv[2]

# Paranoia level of each rule, from its tag in the rule files.
level = {}
for conf in glob.glob(os.path.join(src, "rules", "*.conf")):
    text = open(conf, encoding="utf-8", errors="replace").read()
    for block in re.split(r"\n(?=SecRule|SecAction)", text):
        rid = re.search(r"\bid:(\d+)", block)
        pl = re.search(r"paranoia-level/(\d)", block)
        if rid and pl:
            level[int(rid.group(1))] = int(pl.group(1))

def build(inp):
    if "encoded_request" in inp:
        return base64.b64decode(inp["encoded_request"])
    method = inp.get("method", "GET")
    uri = inp.get("uri", "/")
    version = inp.get("version", "HTTP/1.1")
    headers = dict(inp.get("headers") or {})
    data = inp.get("data")
    if isinstance(data, list):
        data = "".join(data)
    body = b"" if data is None else str(data).encode("utf-8", "surrogateescape")
    names = {k.lower() for k in headers}
    if inp.get("autocomplete_headers", True):
        if body and "content-length" not in names and "transfer-encoding" not in names:
            headers["Content-Length"] = str(len(body))
        if body and "content-type" not in names:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
    head = f"{method} {uri} {version}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
    return head.encode("utf-8", "surrogateescape") + body

count = 0
for path in sorted(glob.glob(os.path.join(src, "tests/regression/tests/REQUEST-*/*.yaml"))):
    family = os.path.basename(os.path.dirname(path)).removeprefix("REQUEST-")
    doc = yaml.safe_load(open(path, encoding="utf-8"))
    if not isinstance(doc, dict):
        continue
    rule = int(doc.get("rule_id", 0))
    for test in doc.get("tests") or []:
        for n, stage in enumerate(test.get("stages") or []):
            inp, log = stage.get("input") or {}, (stage.get("output") or {}).get("log") or {}
            if rule in (log.get("expect_ids") or []):
                ext = "black"
            elif rule in (log.get("no_expect_ids") or []):
                ext = "white"
            else:
                continue
            d = os.path.join(out, f"pl{level.get(rule, 0)}", family)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, f"{rule}-{test['test_id']}-{n}.{ext}"), "wb") as f:
                f.write(build(inp))
            count += 1
print(f"{count} samples written to {out}")
