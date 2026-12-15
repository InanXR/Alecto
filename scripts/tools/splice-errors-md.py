#!/usr/bin/env python3
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
"""splice-errors-md.py — the ERRORS.md side of 0.0.2 item-58 Δ5.

The generator (cmd/gen_errors.c) emits the catalog table to a file;
this script splices it between the gen-errors markers in
docs/reference/ERRORS.md (the hand-written prose stays outside).

    splice-errors-md.py <generated-table.md> <ERRORS.md>        # splice
    splice-errors-md.py --check <generated-table.md> <ERRORS.md> # verify
"""
import sys

BEGIN = "<!-- gen-errors:begin -->"
END = "<!-- gen-errors:end -->"


def main():
    args = sys.argv[1:]
    check = False
    if args and args[0] == "--check":
        check = True
        args = args[1:]
    if len(args) != 2:
        print("usage: splice-errors-md.py [--check] <gen.md> <ERRORS.md>",
              file=sys.stderr)
        return 2
    gen_path, md_path = args
    gen = open(gen_path).read()
    if not gen.endswith("\n"):
        gen += "\n"
    doc = open(md_path).read()
    if BEGIN not in doc or END not in doc:
        print("splice-errors-md: markers missing in %s" % md_path,
              file=sys.stderr)
        return 1
    head = doc[:doc.index(BEGIN)]
    tail = doc[doc.index(END) + len(END):]
    new = head + BEGIN + "\n" + gen + END + tail
    if check:
        if new == doc:
            return 0
        print("splice-errors-md: the ERRORS.md catalog block is stale",
              file=sys.stderr)
        return 1
    open(md_path, "w").write(new)
    return 0


if __name__ == "__main__":
    sys.exit(main())
