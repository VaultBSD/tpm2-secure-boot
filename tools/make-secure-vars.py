#!/usr/bin/env python3
"""Enroll UEFI Secure Boot keys (PK=KEK=db) into a COPY of an OVMF VARS flash.

Thin wrapper over virt-firmware (run via uvx). The deployed gkout2 v4 loader is
signed with artifacts-sbe/s.pem, so that is the cert to enroll. OVMF VARS is an
EDK2 authenticated-variable store; virt-firmware handles the binary format.

Usage:
  make-secure-vars.py INPUT_VARS CERT_PEM OUTPUT_VARS
  make-secure-vars.py --self-check

Never modifies INPUT. Refuses to clobber an existing OUTPUT.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

GLOBAL_GUID = "8be4df61-93ca-11d2-aa0d-00e09800686f"
VIRT_FW = ["uvx", "--from", "virt-firmware", "virt-fw-vars"]
# OVMF VARS template; override with OVMF_VARS if your distro keeps it elsewhere.
TEMPLATE = os.environ.get("OVMF_VARS", "/usr/share/OVMF/x64/OVMF_VARS.4m.fd")


def enroll(input_vars, cert_pem, output_vars):
    if os.path.realpath(input_vars) == os.path.realpath(output_vars):
        sys.exit("input and output must be different files")
    if os.path.exists(output_vars):
        sys.exit(f"refusing to clobber existing {output_vars}")
    for f in (input_vars, cert_pem):
        if not os.path.isfile(f):
            sys.exit(f"missing file: {f}")
    shutil.copyfile(input_vars, output_vars)
    cmd = VIRT_FW + ["--inplace", output_vars,
                     "--set-pk", GLOBAL_GUID, cert_pem,
                     "--add-kek", GLOBAL_GUID, cert_pem,
                     "--add-db", GLOBAL_GUID, cert_pem]
    r = subprocess.run(cmd)
    if r.returncode != 0:
        os.unlink(output_vars)
        sys.exit(f"virt-fw-vars failed (rc={r.returncode}); removed partial output")
    print(f"enrolled PK=KEK=db from {cert_pem} into {output_vars}")


def self_check():
    with tempfile.TemporaryDirectory(prefix="sbvars-check.") as d:
        # self-contained: generate a throwaway cert (no external dependency)
        cert = os.path.join(d, "test.pem")
        key = os.path.join(d, "test.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-keyout", key, "-out", cert, "-days", "1", "-sha256",
                        "-nodes", "-subj", "/CN=sbvars-self-check"],
                       capture_output=True, check=True)
        inp = os.path.join(d, "in.fd")
        out = os.path.join(d, "out.fd")
        shutil.copyfile(TEMPLATE, inp)
        before = open(inp, "rb").read()
        enroll(inp, cert, out)
        assert open(inp, "rb").read() == before, "INPUT was modified"
        dump = subprocess.run(VIRT_FW + ["-i", out, "-p"],
                              capture_output=True, text=True, check=True).stdout
        for v in ("PK", "KEK", "db"):
            assert any(ln.split()[0] == v for ln in dump.splitlines() if ln.strip()), \
                f"{v} missing from enrolled VARS"
        # cert round-trip: extract and compare DER against the source cert
        with tempfile.TemporaryDirectory(prefix="sbvars-certs.") as cd:
            subprocess.run(VIRT_FW + ["-i", out, "--extract-certs"],
                           cwd=cd, capture_output=True, check=True)
            want = subprocess.run(["openssl", "x509", "-in", cert, "-outform", "der"],
                                  capture_output=True, check=True).stdout
            extracted = [f for f in os.listdir(cd) if f.startswith(("PK-", "db-"))]
            assert extracted, "no certs extracted"
            for f in extracted:
                got = subprocess.run(["openssl", "x509", "-in", os.path.join(cd, f),
                                      "-outform", "der"], capture_output=True, check=True).stdout
                assert got == want, f"extracted {f} does not match source cert"
        # clobber refusal
        r = subprocess.run([sys.executable, __file__, inp, cert, out],
                           capture_output=True)
        assert r.returncode != 0, "should refuse to clobber existing output"
    print("SELF_CHECK_PASS")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("input_vars", nargs="?")
    ap.add_argument("cert_pem", nargs="?")
    ap.add_argument("output_vars", nargs="?")
    a = ap.parse_args()
    if a.self_check:
        self_check()
        return
    if not (a.input_vars and a.cert_pem and a.output_vars):
        ap.error("need INPUT_VARS CERT_PEM OUTPUT_VARS (or --self-check)")
    enroll(a.input_vars, a.cert_pem, a.output_vars)


if __name__ == "__main__":
    main()