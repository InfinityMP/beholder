#!/usr/bin/env python3
"""THIRD_PARTY_NOTICES.txt for the client library: every crate compiled into beholder.dll /
libbeholder.so (normal dependencies, no proc-macros or build-only crates), with each crate's own
licence files. Usage: tools/third-party-notices.py <target-triple>... > THIRD_PARTY_NOTICES.txt"""
import json, os, subprocess, sys


def walk(root, nodes):
    seen, stack = set(), [root]
    while stack:
        i = stack.pop()
        if i in seen:
            continue
        seen.add(i)
        for d in nodes[i]["deps"]:
            if any(k["kind"] is None for k in d["dep_kinds"]):
                p = pkgs[d["pkg"]]
                if any("proc-macro" in t["kind"] for t in p["targets"]):
                    continue
                stack.append(d["pkg"])
    return seen


pkgs, seen = {}, set()
for target in sys.argv[1:]:
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--filter-platform", target], text=True))
    pkgs.update({p["id"]: p for p in meta["packages"]})
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = next(p["id"] for p in meta["packages"] if p["name"] == "beholder-client")
    seen |= walk(root, nodes)

out = ["Third-party software in the Beholder client library (beholder.dll / libbeholder.so).",
       "Each crate keeps its own licence; their licence files follow.", ""]
for i in sorted(seen, key=lambda i: pkgs[i]["name"]):
    p = pkgs[i]
    if p["name"].startswith("beholder-"):
        continue
    d = os.path.dirname(p["manifest_path"])
    files = sorted(f for f in os.listdir(d) if f.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE")))
    out += ["=" * 78, f"{p['name']} {p['version']}  ({p.get('license') or 'see files'})",
            p.get("repository") or "", "=" * 78]
    for f in files:
        path = os.path.join(d, f)
        if os.path.isfile(path):
            out += [f"--- {f}", open(path, encoding="utf-8", errors="replace").read().rstrip(), ""]
    if not files:
        out += [f"(no licence file shipped in the crate; licence: {p.get('license')})", ""]
print("\n".join(out))
