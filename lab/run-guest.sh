#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Run a command inside a sbe VM over SSH (the guest user is sbe).
#
# Usage: run-guest.sh <vm-name> <command ...>
#         run-guest.sh sbe-test 'sudo pkg install -r tpm2-tools'
#
# Requires the VM to be running (start it with run-secure-boot.sh).
set -eu

VM=${1:-}
[[ -n $VM ]] || { echo 'usage: run-guest.sh sbe-build|sbe-test <cmd...>' >&2; exit 1; }
shift

case "$VM" in
    sbe-build) SSH_PORT=2232 ;;
    sbe-test)  SSH_PORT=2233 ;;
    *) echo "VM must be sbe-build or sbe-test, got: $VM" >&2; exit 1 ;;
esac

REPO=$(realpath -e -- "$(dirname -- "$0")/..")
SSH_KEY="$REPO/.qemu/secure-boot-tpm2/id_ed25519"
[[ -f $SSH_KEY ]] || { echo "missing $SSH_KEY (run install-secure-boot.sh first)" >&2; exit 1; }

KH=$(mktemp)
trap 'rm -f "$KH"' EXIT

exec ssh -F /dev/null \
    -i "$SSH_KEY" \
    -p "$SSH_PORT" \
    -o BatchMode=yes \
    -o ConnectTimeout=10 \
    -o StrictHostKeyChecking=accept-new \
    -o UserKnownHostsFile="$KH" \
    -o User=sbe \
    "sbe@127.0.0.1" "$@"
