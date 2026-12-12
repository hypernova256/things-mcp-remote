"""Check every pinned package in requirements.txt against the OSV database.

Stdlib only. Prints one line per affected package and exits 1 if any are
vulnerable, 2 if the check itself failed (so a network blip isn't read as
"all clear"). Only package names and versions are sent to api.osv.dev.
"""

import json
import re
import sys
import urllib.request
from pathlib import Path

REQ = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("requirements.txt")
PIN = re.compile(r"^([A-Za-z0-9_.\-]+)==([^\s;\\]+)")


def main() -> int:
    pins = [m.groups() for line in REQ.read_text().splitlines() if (m := PIN.match(line))]
    if not pins:
        print(f"no pins found in {REQ}")
        return 2
    body = json.dumps({"queries": [
        {"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in pins
    ]}).encode()
    req = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch", data=body,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            results = json.load(r)["results"]
    except Exception as e:  # noqa: BLE001 - any failure means "unknown", not "safe"
        print(f"OSV query failed: {e}")
        return 2

    hits = [(n, v, [x["id"] for x in res.get("vulns", [])])
            for (n, v), res in zip(pins, results) if res.get("vulns")]
    for n, v, ids in hits:
        print(f"{n}=={v}: {', '.join(ids)}")
    print(f"checked {len(pins)} packages, {len(hits)} vulnerable")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
