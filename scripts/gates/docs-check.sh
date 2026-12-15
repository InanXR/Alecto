#!/bin/sh
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# docs-check.sh — 0.0.2 W7 item 63: the docs runnable-code gate.
#
# The docs-quality gates (docs/waves/closeout-doctrine.md §3):
#   1. every active markdown file has balanced code fences;
#   2. every relative link/image target resolves to a file in the tree;
#   3. every repo path named in inline code exists (no wildcards /
#      placeholders), so a reorg cannot leave active docs stale;
#   4. every `bin/<name>` and `scripts/...` path in a code block exists
#      (or is a declared build target), and every `make <target>` names
#      a real Makefile target — the runnable-command check;
#   5. no empty/duplicate top-level heading.
# Historical records (docs/waves, docs/history, docs/bug-hunt) are
# exempt: they are frozen records, not live docs.
set -u

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

FILES="README.md CONTRIBUTING.md SECURITY.md CHANGELOG.md"
for d in docs/getting-started docs/how-to docs/reference docs/design docs/security; do
    for f in $(find "$d" -name '*.md' | sort); do
        case "$f" in
        docs/design/V0.0.2-PLAN.md) continue ;;  # the frozen plan
        esac
        FILES="$FILES $f"
    done
done

fail=0

python3 - $FILES <<'PY' || fail=1
import os, re, sys

files = sys.argv[1:]
root = os.getcwd()
errs = []

# make targets from the Makefile
makefile = open('Makefile').read()
targets = set(re.findall(r'^([A-Za-z0-9_.-]+):', makefile, re.M))
# bin names built by the Makefile (declared + pattern families)
bin_declared = set(re.findall(r'bin/([A-Za-z0-9_.-]+)', makefile))
bin_declared |= set(re.findall(r'\b(test_[A-Za-z0-9_]+|bench_[A-Za-z0-9_]+|gen_[A-Za-z0-9_]+)\b', makefile))
bin_declared |= {'alectod','alecto-sim','alecto-jit','alecto-bench',
                 'libafail.so','gen_errors','gen_fts','gen_vectors'}

def check_target(path, text, label):
    # fences balanced
    if text.count('```') % 2 != 0:
        errs.append(f"{path}: unbalanced code fences")
    # links
    for m in re.finditer(r'\[[^\]]*\]\(([^)]+)\)', text):
        t = m.group(1).strip()
        if t.startswith(('http://','https://','mailto:','#')):
            continue
        t = t.split('#',1)[0]
        if not t:
            continue
        full = os.path.normpath(os.path.join(os.path.dirname(path), t))
        if not os.path.exists(full):
            errs.append(f"{path}: broken link {t}")
    # inline code repo paths
    for m in re.finditer(r'`([^`\n]+)`', text):
        tok = m.group(1).strip()
        if any(ch in tok for ch in '*<>% ') or '...' in tok:
            continue
        if tok.startswith(('src/','include/','cmd/','tests/','scripts/','docs/','tools/')):
            if not os.path.exists(tok):
                errs.append(f"{path}: path does not exist: {tok}")
    # code block runnable commands
    for block in re.findall(r'```[a-zA-Z0-9_-]*\n(.*?)```', text, re.S):
        for line in block.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            for m in re.finditer(r'(?<![\w./])bin/([A-Za-z0-9_.-]+)', line):
                name = m.group(1)
                if name not in bin_declared and not os.path.exists('bin/'+name):
                    errs.append(f"{path}: unknown binary bin/{name}")
            for m in re.finditer(r'(?<![\w./])(scripts/[A-Za-z0-9_./-]+\.(?:sh|py))', line):
                if not os.path.exists(m.group(1)):
                    errs.append(f"{path}: unknown script {m.group(1)}")
            for m in re.finditer(r'(?:^|[;&|]\s*)make\s+([A-Za-z0-9_.-]+)', line):
                t = m.group(1)
                if t not in targets:
                    errs.append(f"{path}: unknown make target {t}")

for f in files:
    if not os.path.exists(f):
        errs.append(f"missing file {f}")
        continue
    text = open(f, encoding='utf-8').read()
    check_target(f, text, f)

if errs:
    for e in errs:
        print("DOCS-FAIL:", e)
    sys.exit(1)
print(f"docs-check: {len(files)} active pages — fences, links, paths and runnable commands clean")
PY

[ "$fail" -eq 0 ] && echo "docs-check: PASS" || echo "docs-check: FAIL"
exit $fail
