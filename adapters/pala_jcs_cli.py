"""Adapter: the Palimpsests RFC 8785 function behind the a2a-jcs-v01 verifier contract.

Contract (agent-evidence-vectors docs/reference/corpus-readers.md):
  <verifier> rfc8785 <input.json>   exit 0 and {"canonical_utf8_hex": ...} on stdout,
                                    exit 1 when the input has no canonical form.
The parser and canonicalizer are palimpsests.audit.canonical_json.loads and
canonical_json, the function PALA-1's inference profile digests payloads with, imported
from a local clone given by PALIMPSESTS_SRC (its src/ directory). Nothing of ours is
mixed in.
"""
import json
import os
import sys

sys.path.insert(0, os.environ["PALIMPSESTS_SRC"])
from palimpsests.audit.canonical_json import canonical_json, loads  # noqa: E402


def main(argv):
    if len(argv) != 3 or argv[1] not in ("rfc8785", "card-signing-input"):
        print("usage: pala_jcs_cli.py rfc8785 <input.json>", file=sys.stderr)
        return 2
    raw = open(argv[2], "rb").read()
    try:
        out = canonical_json(loads(raw))
    except Exception as exc:  # any refusal means: no canonical form
        print(type(exc).__name__, file=sys.stderr)
        return 1
    print(json.dumps({"canonical_utf8_hex": out.hex()}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
