#!/usr/bin/env python3
"""Check whether apply_patch.py's source anchors still hold on each branch.

For every branch we:
  1. fetch the 9 files apply_patch.py anchors on from cgit.freebsd.org
     (falling back to raw.githubusercontent.com/freebsd/freebsd-src on error),
  2. drop them into a throwaway tree,
  3. run apply_patch.py against that tree,
  4. report PASS or the failing anchor.

Usage: python3 check_branches.py /path/to/patch
"""
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

BASE_URLS = [
    "https://cgit.freebsd.org/src/plain/{rel}?h={branch}",
    "https://raw.githubusercontent.com/freebsd/freebsd-src/{branch}/{rel}",
]
BRANCHES = ["releng/15.1", "releng/15.2", "stable/15", "main"]
ANCHOR_FILES = [
    "stand/efi/loader/Makefile",
    "stand/efi/loader/efi_main.c",
    "stand/efi/loader/main.c",
    "stand/common/interp.c",
    "stand/libsa/geli/geliboot.c",
    "share/mk/src.opts.mk",
    "sys/amd64/conf/GENERIC",
    "sys/conf/files",
    "sys/conf/options",
]


def fetch_anchor(branch: str, rel: str) -> bytes:
    last_err = None
    for tmpl in BASE_URLS:
        url = tmpl.format(branch=branch, rel=rel)
        try:
            with urllib.request.urlopen(url, timeout=60) as resp:
                return resp.read()
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"failed to fetch {rel} on {branch}: {last_err}")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {Path(sys.argv[0]).name} PATCH_DIR", file=sys.stderr)
        return 2
    repo = Path(sys.argv[1]).resolve()
    if not (repo / "apply_patch.py").is_file():
        print(f"not a patch directory: {repo}", file=sys.stderr)
        return 2

    results = {}
    for branch in BRANCHES:
        print(f"\n=== {branch} ===")
        with tempfile.TemporaryDirectory(prefix="gkut2_branch_") as td:
            tree = Path(td)
            ok = True
            for rel in ANCHOR_FILES:
                try:
                    data = fetch_anchor(branch, rel)
                except Exception as exc:
                    print(f"  FETCH FAIL {rel}: {exc}")
                    ok = False
                    break
                dest = tree / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
            if not ok:
                results[branch] = "FETCH-FAIL"
                continue
            # Also drop in this repo's own new stand/ and sys/ files.
            shutil.copytree(repo / "stand", tree / "stand", dirs_exist_ok=True)
            shutil.copytree(repo / "sys", tree / "sys", dirs_exist_ok=True)
            proc = subprocess.run(
                ["python3", str(repo / "apply_patch.py"), "--target-dir", str(tree)],
                cwd=repo,
                capture_output=True,
                text=True,
            )
            if proc.returncode == 0:
                results[branch] = "PASS"
                print("  PASS - all anchors hold")
            else:
                err = (proc.stderr or proc.stdout).strip()
                last = err.splitlines()[-1] if err else "(no output)"
                results[branch] = "FAIL: " + last
                print("  FAIL")
                print(f"  {last}")

    print("\n--- Summary ---")
    for b in BRANCHES:
        print(f"  {b:12s}  {results[b]}")
    return 0 if all(v == "PASS" for v in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
