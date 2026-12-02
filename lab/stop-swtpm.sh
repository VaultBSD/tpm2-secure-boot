#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Stop the swtpm daemon for a VM. Run from the host.
# Usage: stop-swtpm.sh sbe-build|sbe-test
set -euo pipefail
VM=${1:?usage: stop-swtpm.sh VM}
REPO=$(realpath -e -- "$(dirname -- "${BASH_SOURCE[0]}")/..")
PIDF="$REPO/.qemu/secure-boot-tpm2/$VM/tpm/swtpm.pid"
[[ -f $PIDF ]] || { echo "no swtpm pidfile for $VM (nothing to stop)"; exit 0; }
pid=$(cat "$PIDF")
if kill -0 "$pid" 2>/dev/null; then
    # PTM_SHUTDOWN over the control channel is the polite path; swtpm
    # honours SIGTERM gracefully too and preserves its state files.
    kill "$pid"
    for _ in $(seq 1 20); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.25
    done
    kill -0 "$pid" 2>/dev/null && { echo "swtpm $pid still alive; kill -9 it" >&2; exit 1; }
    echo "swtpm for $VM stopped (pid $pid); state preserved in .qemu/secure-boot-tpm2/$VM/tpm/state"
else
    echo "swtpm for $VM not running (stale pidfile removed)"
fi
rm -f "$PIDF" "$REPO/.qemu/secure-boot-tpm2/$VM/tpm/ctrl.sock" "$REPO/.qemu/secure-boot-tpm2/$VM/tpm/sock"
