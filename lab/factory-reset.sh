#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Factory-reset a lab VM's emulated TPM and relaunch it.
# Usage: ./factory-reset.sh [sbe-test]
#
# WARNING: wipes the VM's TPM state. Any GELI key wrapped by that TPM becomes
# unrecoverable — re-provision afterwards (setup_gkut2.py is one-shot per TPM).
set -euo pipefail
VM=${1:-sbe-test}
REPO=$(realpath -e -- "$(dirname -- "${BASH_SOURCE[0]}")/..")
STATE="$REPO/.qemu/secure-boot-tpm2"
S="$STATE/$VM"

# 1. Graceful guest shutdown, then QEMU quit. A hard quit alone can leave the
#    msdosfs ESP with a truncated bootx64.efi (the guest never synced), which
#    makes OVMF report "Boot0002 ... Not Found" on the next boot.
case "$VM" in
    sbe-build) PORT=${SBE_BUILD_SSH_PORT:-2232} ;;
    *)         PORT=${SBE_TEST_SSH_PORT:-2233} ;;
esac
ssh -i "$STATE/id_ed25519" -p "$PORT" -o StrictHostKeyChecking=no \
    -o ConnectTimeout=5 "sbe@127.0.0.1" 'sudo shutdown -p now' 2>/dev/null || true
for _ in $(seq 1 30); do
    [[ -f "$S/qemu.pid" ]] && kill -0 "$(cat "$S/qemu.pid")" 2>/dev/null || break
    sleep 1
done
if [[ -S "$S/qmp.sock" ]]; then
    python3 - "$S/qmp.sock" <<'EOF'
import socket, json, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(10)
s.connect(sys.argv[1])
def cmd(o): s.sendall(json.dumps(o).encode() + b"\n")
cmd({"execute": "qmp_capabilities"}); time.sleep(0.3)
cmd({"execute": "quit"}); print("qmp quit sent")
EOF
fi
# 2. Wait for QEMU to exit, then clean up leftovers.
for _ in $(seq 1 20); do
    [[ -f "$S/qemu.pid" ]] && kill -0 "$(cat "$S/qemu.pid")" 2>/dev/null || break
    sleep 1
done
for f in "$S/tpm/swtpm.pid" "$S/qemu.pid"; do
    [[ -f "$f" ]] && kill "$(cat "$f")" 2>/dev/null || true
done
sleep 2
# 3. Wipe TPM state (fresh TPM: no stale keys, no auth lockout).
rm -rf "$S/tpm/state"; mkdir -p "$S/tpm/state"
rm -f "$S/tpm/ctrl.sock" "$S/tpm/swtpm.pid" "$S/qmp.sock" "$S/qemu.pid"
echo "TPM state wiped for $VM"
# 4. Relaunch with the same wiring.
SBE_TPM_MODE=swtpm SBE_SCRATCH_DISK=1 SBE_SECURE_BOOT=0 "$REPO/lab/run-secure-boot.sh" "$VM"
echo "relaunched $VM"