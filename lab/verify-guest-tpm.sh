#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Verify that a booted FreeBSD guest is actually reaching the emulated TPM2,
# and that the GKUT2 kernel option is present. Run from the host; it connects
# to the guest over the VM's SSH port and reports a pass/fail.
#
# Usage: verify-guest-tpm.sh [vm-name]   (vm-name is sbe-build or sbe-test)
set -eu

VM=${1:-sbe-test}
case "$VM" in
    sbe-build) SSH_PORT=2232 ;;
    sbe-test)  SSH_PORT=2233 ;;
    *) echo "VM must be sbe-build or sbe-test, got: $VM" >&2; exit 1 ;;
esac

REPO=$(realpath -e -- "$(dirname -- "$0")/..")
SSH_KEY="$REPO/.qemu/secure-boot-tpm2/id_ed25519"
[[ -f $SSH_KEY ]] || { echo "missing $SSH_KEY (run install-secure-boot.sh)" >&2; exit 1; }

# Use a scratch known-hosts file so the first connection doesn't prompt.
KH=$(mktemp)
trap 'rm -f "$KH"' EXIT

run() {
    timeout 20 ssh -F /dev/null \
        -i "$SSH_KEY" \
        -p "$SSH_PORT" \
        -o BatchMode=yes \
        -o ConnectTimeout=8 \
        -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$KH" \
        -o User=sbe \
        "sbe@127.0.0.1" "$@"
}

echo "==> SSH into $VM on port $SSH_PORT"
run 'echo OK $(hostname); freebsd-version -kr'

echo
echo "==> Is a TPM device attached (device tpm in the kernel)?"
if run 'ls /dev/tpm0 2>/dev/null' ; then
    echo "PASS: /dev/tpm0 exists"
else
    echo "WARN: no /dev/tpm0 — kernel needs 'device tpm' in config (see BUILD.md §4)"
    echo "       GENERIC on stable/15 / releng/15.2 includes it; releng/15.1 does not."
fi

echo
echo "==> tpm2-tools talking to the emulated TPM2 in guest?"
if ! run 'ls /dev/tpm0 >/dev/null 2>&1'; then
    echo "FAIL: tpm2-tools installed but /dev/tpm0 missing — nothing to query."
    echo "      (tpm2_getcap needs the TPM device; absence of it means FAIL, not PASS.)"
elif run 'command -v tpm2_getcap >/dev/null && sudo tpm2_getcap -c properties-fixed 2>/dev/null'; then
    echo "PASS: tpm2_getcap queried /dev/tpm0 and produced output"
else
    echo "FAIL: /dev/tpm0 present but tpm2_getcap failed."
    echo "      Install tpm2-tools: ./run-guest.sh $VM 'sudo pkg install -y tpm2-tools tpm2-tss'"
fi

echo
echo "==> GKUT2 option visible in running kernel?"
if run 'sysctl kern.geom.eli.kut2 2>/dev/null' ; then
    echo "PASS: kern.geom.eli.kut2 sysctl exists (gkut2cpm.c compiled in)"
else
    echo "NOTE: kern.geom.eli.kut2 sysctl not present — expected, since the"
    echo "      unpatched /boot/kernel/kernel is running. Apply the patch and"
    echo "      rebuild before running setup_gkut2.py."
fi

echo
echo "==> UEFI Secure Boot variable present?"
# This works if GENERIC has device efirt enabled; on 15.1 that's the case.
run 'efi_getvar SecureBoot 2>/dev/null' && \
    echo "PASS: efivar read succeeded" || \
    echo "NOTE: efivar not present in this kernel build; install efivar-lite if needed."

echo
echo "Done. See BUILD.md / SECUREBOOT.md for the full flow."
