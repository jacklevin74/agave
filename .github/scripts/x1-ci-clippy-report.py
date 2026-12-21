#!/usr/bin/env python3
"""X1 CI (x1-ci.yml): sort the clippy diagnostics of one `cargo clippy
--message-format=json-diagnostic-rendered-ansi` run by package.

usage: x1-ci-clippy-report.py <cargo json output> <cargo exit status> [lenient package ...]

Every diagnostic is printed. Warnings in a lenient package (one with known,
pre-existing lints) are reported as GitHub warning annotations; a warning in
any other package, any error, or a failed cargo run fails the step.
"""

import collections
import json
import sys


def package_name(package_id):
    # `path+file:///dir#name@1.0.0`, `path+file:///name#1.0.0` (new format)
    # or `name 1.0.0 (path+file:///dir)` (old format).
    if " " in package_id:
        return package_id.split(" ", 1)[0]
    url, _, frag = package_id.partition("#")
    if "@" in frag:
        return frag.split("@", 1)[0]
    return url.rstrip("/").rsplit("/", 1)[-1]


def main():
    path, cargo_status, lenient = sys.argv[1], int(sys.argv[2]), set(sys.argv[3:])
    counts = collections.Counter()
    seen = set()
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line.startswith("{"):
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-message":
            continue
        diag = msg["message"]
        level = diag.get("level")
        if level not in ("warning", "error") or not diag.get("spans"):
            continue  # e.g. "N warnings emitted"
        rendered = diag.get("rendered") or diag.get("message", "")
        # The same lint in lib and lib-test targets comes twice.
        if rendered in seen:
            continue
        seen.add(rendered)
        pkg = package_name(msg["package_id"])
        counts[(pkg, level)] += 1
        print(f"[{pkg}] {rendered}", end="" if rendered.endswith("\n") else "\n")
        span = next((s for s in diag["spans"] if s.get("is_primary")), diag["spans"][0])
        kind = "warning" if level == "warning" and pkg in lenient else "error"
        title = diag.get("message", "").replace("\n", " ")
        print(f"::{kind} file={span['file_name']},line={span['line_start']},"
              f"title=clippy {level} ({pkg})::{title}")

    print("\nclippy diagnostics by package:")
    failed = cargo_status != 0
    for (pkg, level), n in sorted(counts.items()):
        denied = level == "error" or pkg not in lenient
        failed |= denied
        print(f"  {pkg}: {n} {level}(s){'  <- denied' if denied else '  (lenient: pre-existing)'}")
    if not counts:
        print("  none")
    if cargo_status != 0:
        print(f"cargo clippy exited with status {cargo_status}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
