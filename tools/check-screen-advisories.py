#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Are there known security advisories against what the screens' viewers are made of: the crates of
the RDP viewer (tools/ironrdp/Cargo.lock) and noVNC with pako? The lists are OSV's (osv.dev), which
has RustSec's and GitHub's. Fails if one is found that is not in tools/screen-advisories-known.

  check-screen-advisories.py            gets the lists (needs a network; only the names and
                                        versions of public packages are sent)
  check-screen-advisories.py --list DIR takes them from DIR/*.json (OSV's records), for the test
"""
import io
import json
import os
import re
import sys
import tomllib
import urllib.request
import zipfile

top = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CRATES = "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip"


def ours():
    """(ecosystem, name, version) of everything."""
    lock = tomllib.load(open(f"{top}/tools/ironrdp/Cargo.lock", "rb"))
    out = [("crates.io", p["name"], p["version"]) for p in lock["package"] if p["name"] != "con-ng-rdp"]
    script = open(f"{top}/tools/build-novnc.sh").read()
    readme = open(f"{top}/console/internal/webterm/screen/src/vendor/README.md").read()
    novnc = re.search(r"noVNC (\d+\.\d+\.\d+)", readme)
    pako = re.search(r"pako[- ]v?(\d+\.\d+\.\d+)", script + readme)
    if not novnc or not pako:
        sys.exit("which noVNC and pako are used? build-novnc.sh or the README does not say")
    return out + [("npm", "@novnc/novnc", novnc[1]), ("npm", "pako", pako[1])]


def key(v):
    """A version as something to compare (semver.org, 11)."""
    v = v.split("+")[0]
    main, _, pre = v.partition("-")
    nums = tuple(int(n) for n in (main.split(".") + ["0", "0"])[:3])
    return nums, not pre, [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")] if pre else []


def hit(affected, version):
    if version in affected.get("versions", []):
        return True
    for r in affected.get("ranges", []):
        if r["type"] not in ("SEMVER", "ECOSYSTEM"):  # both lists here have versions of that kind
            continue
        inside = False
        for e in sorted((e for e in r["events"] if "limit" not in e), key=lambda e: key(next(iter(e.values())))):
            kind, at = next(iter(e.items()))
            if kind == "introduced" and key(at) <= key(version):
                inside = True
            elif kind == "fixed" and key(at) <= key(version) or kind == "last_affected" and key(at) < key(version):
                inside = False
        if inside:
            return True
    return False


def blind(affected):
    """Nothing in it that a version can be compared with (a range of commits)."""
    return not affected.get("versions") and not any(r["type"] in ("SEMVER", "ECOSYSTEM") for r in affected.get("ranges", []))


def get(url, body=None):
    req = urllib.request.Request(url, data=body and json.dumps(body).encode(), headers={"User-Agent": "advisory-check"})
    return urllib.request.urlopen(req, timeout=120).read()


def records(parts):
    if len(sys.argv) == 3 and sys.argv[1] == "--list":
        names = [n for n in sorted(os.listdir(sys.argv[2])) if n.endswith(".json")]
        return [json.load(open(os.path.join(sys.argv[2], n))) for n in names]
    if len(sys.argv) != 1:
        sys.exit(__doc__)
    with zipfile.ZipFile(io.BytesIO(get(CRATES))) as z:
        out = [json.loads(z.read(n)) for n in z.namelist()]
    for eco, name, _ in parts:
        if eco == "npm":  # that whole list is large
            out += json.loads(get("https://api.osv.dev/v1/query", {"package": {"ecosystem": eco, "name": name}})).get("vulns", [])
    return out


parts, known = ours(), {}
for line in open(f"{top}/tools/screen-advisories-known"):
    if line.strip() and not line.startswith("#"):
        ident, name, version, why = line.strip().split(" ", 3)
        known[ident, name, version] = why
found = records(parts)
if not found:
    sys.exit("the list is empty: nothing was checked")
bad = 0
for r in found:
    if r.get("withdrawn"):
        continue
    for eco, name, version in parts:
        about = [a for a in r.get("affected", []) if a.get("package", {}).get("ecosystem") == eco and a["package"]["name"] == name]
        unread = any(blind(a) for a in about)
        if unread or any(hit(a, version) for a in about):
            why = next((known[i, name, version] for i in [r["id"], *r.get("aliases", [])] if (i, name, version) in known), None)
            bad += why is None
            print(f"{'known' if why else 'FOUND'} {r['id']} {name} {version}: {r.get('summary', '')}" + (" (it names no versions: look at it)" if unread else "") + (f" ({why})" if why else ""))
print(f"{len(parts)} packages against {len(found)} advisories: {bad} not looked at yet")
sys.exit(bad > 0)
