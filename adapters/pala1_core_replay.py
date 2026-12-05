"""Adapter: replay two archived PALA-1 verifiers on the frozen v1.0 vectors.

Usage: python -I adapters/pala1_core_replay.py <Palimpsests clone>

The two verifiers are not ours and not the project's reference code. Each was written from
the PALA-1 text alone by someone outside the project at the time of the run, and each is
archived in the project's repository with its run record:

  docs/specs/pala-1/independent-runs/kurdybaylo/pala_verify.py   run #4, Python stdlib
  docs/specs/pala-1/independent-runs/turak/verifier/             run #5, Perl core modules

The inputs are the four files the project's verification kit pins, taken from the tag
pala1-v1.0 and checked against the kit's digests. This adapter compares the run #4
verifier's output with the Section 8 values and the demos of test-vectors.json; the run #5
suite compares its own and prints MATCH/DIVERGE and pass/fail counts, which are read from
its output. Nothing of ours computes a PALA-1 value. Needs git, python3 and perl.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

TAG = "pala1-v1.0"
KIT = {  # docs/specs/pala-1/verification-kit: the core track's four pinned inputs
    "PALA-1.md": "b4ea536bec5d4a52cf1f2bbbd20ee8ea25b627bab41d7fa5da4012bd114381d5",
    "profiles/robotics.md": "20093ccd12075aef2062603b5282df83e70ce3a59944173d930183ca6e36fe56",
    "profiles/inference.md": "3ef8feb3017bd24ca117710c7983641ee5a3803272b6dea82937d60735449a0f",
    "test-vectors.json": "476c05ce8ef765c57b0b67bea8ac4ddf73a85d8e0435aac38b19831ae20a8193",
}
RUNS = "docs/specs/pala-1/independent-runs"


def sha256(path):
    import hashlib
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def build_package(clone, pkg):
    os.makedirs(os.path.join(pkg, "profiles"))
    ok = True
    for name, want in KIT.items():
        blob = subprocess.run(["git", "-C", clone, "show", f"{TAG}:docs/specs/pala-1/{name}"],
                              check=True, capture_output=True).stdout
        with open(os.path.join(pkg, name), "wb") as f:
            f.write(blob)
        got = sha256(os.path.join(pkg, name))
        ok &= got == want
        print(f"input {name}: {got} {'= kit' if got == want else '!= kit ' + want}")
    return ok


def run4(clone, vectors):
    out = subprocess.run([sys.executable, "-I", os.path.join(clone, RUNS, "kurdybaylo", "pala_verify.py"),
                          vectors], check=True, capture_output=True, text=True).stdout
    got = json.loads(out)
    v = json.load(open(vectors))
    r, m = got["results"], v["merkle"]
    section8 = [
        ("chain_head", r["chain_head"], v["chain_head"]),
        ("chain_ok", r["chain_ok"], v["verify"]["chain_ok"]),
        ("record_count", r["record_count"], v["verify"]["count"]),
        ("breaks", r["breaks"], v["verify"]["breaks"]),
        ("gaps", r["gaps"], v["verify"]["gaps"]),
        ("violations", r["violations"], v["verify"]["violations"]),
        ("complete_to_anchor", r["complete_to_anchor"], v["verify"]["complete_to_anchor"]),
        ("anchor_head equals the computed chain_head", r["anchor_head_equals_chain_head"],
         v["anchor_head"] == r["chain_head"]),
        ("merkle_tree_hash", r["merkle_tree_hash_iterative"], m["tree_hash"]),
        ("merkle_leaf_count", r["merkle_leaf_count_records_tlv"], m["leaf_count"]),
        ("leaf-7 proof verifies", r["proof_verifies"], m["proof_verifies"]),
    ]
    n8 = 0
    for name, a, b in section8:
        n8 += a == b
        print(f"run #4 section 8 {name}: {'MATCH' if a == b else 'DIVERGE'}")
    nd = total = 0
    for demo, expect in v["demos"].items():
        seen = got["demos"].get(demo, {})
        keys = [k for k in expect if k in seen]
        same = all(seen[k] == expect[k] for k in keys)
        total += 1
        nd += same and bool(keys)
        print(f"run #4 demo {demo}: {'MATCH' if same and keys else 'DIVERGE'} on {len(keys)} of {len(expect)} keys")
    print(f"run #4: section 8 {n8}/{len(section8)} MATCH; demos {nd}/{total} MATCH")
    return n8 == len(section8) and nd == total


def run5(clone, pkg, work):
    shutil.copytree(os.path.join(clone, RUNS, "turak", "verifier"), os.path.join(work, "verifier"))
    proc = subprocess.run(["sh", "verifier/run-all.sh"], cwd=work, capture_output=True, text=True,
                          env={**os.environ, "PALA1_PKG": pkg})
    out = proc.stdout + proc.stderr
    for line in out.splitlines():
        if re.search(r"MATCH, \d+ DIVERGE|checks passed|ALL SUITES|FAIL", line):
            print("run #5 " + line.strip())
    return proc.returncode == 0 and "ALL SUITES PASSED" in out


def main(argv):
    if len(argv) != 2:
        print(__doc__.splitlines()[2], file=sys.stderr)
        return 2
    clone = os.path.abspath(argv[1])
    head = subprocess.run(["git", "-C", clone, "rev-parse", "HEAD"], check=True,
                          capture_output=True, text=True).stdout.strip()
    print(f"Palimpsests at {head}; inputs from tag {TAG}")
    with tempfile.TemporaryDirectory() as work:
        pkg = os.path.join(work, "pkg")
        ok = build_package(clone, pkg)
        ok &= run4(clone, os.path.join(pkg, "test-vectors.json"))
        ok &= run5(clone, pkg, work)
    print("replay: " + ("agrees" if ok else "does not agree"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
