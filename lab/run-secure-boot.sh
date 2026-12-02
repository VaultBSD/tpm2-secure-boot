#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Launch sbe-build or sbe-test (see install-secure-boot.sh).
#
#   sbe-build   headless, no display, no TPM
#   sbe-test    secure-boot OVMF CODE + virtual TPM2 (swtpm) + VNC console
#
# The swtpm daemon survives QEMU restarts; stop it with stop-swtpm.sh or by
# killing the pid in "$VARDIR/tpm/swtpm.pid".
#
# TPM wiring (QEMU >= 9, verified against QEMU 11.1.3 + swtpm 0.11.0):
#   swtpm listens on ONE unix socket, --ctrl type=unixio,path=$CTRL.
#   QEMU's -chardev socket path MUST point at that ctrl socket: the
#   tpm-emulator backend treats its chardev as the *control* channel and
#   passes the actual data channel to swtpm via CMD_SET_DATAFD
#   (SCM_RIGHTS) over it. Pointing QEMU at a swtpm --server data socket
#   deadlocks OVMF's TPM init (verified: guest stalls before serial
#   output; with the corrected wiring OVMF boots to login: and writes
#   tpm2-00.permall to the swtpm state dir).
#   Do NOT add --flags not-need-init: QEMU performs the full PTM_INIT.
set -euo pipefail

REPO=$(realpath -e -- "$(dirname -- "${BASH_SOURCE[0]}")/..")
STATE="$REPO/.qemu/secure-boot-tpm2"
VM=${1:?usage: run-secure-boot.sh sbe-build|sbe-test}

FIRE_CODE_DEFAULT=/usr/share/OVMF/x64/OVMF_CODE.4m.fd
FIRE_VARS_DEFAULT=/usr/share/OVMF/x64/OVMF_VARS.4m.fd
SB_CODE_DEFAULT=/usr/share/OVMF/x64/OVMF_CODE.secboot.4m.fd

case "$VM" in
    sbe-build) FIRE_CODE=$FIRE_CODE_DEFAULT; FIRE_VARS=$FIRE_VARS_DEFAULT
               TPM_MODE=off; DISPLAY=off
               SSH_PORT=${SBE_BUILD_SSH_PORT:-2232} ;;
    sbe-test)  TPM_MODE=${SBE_TPM_MODE:-auto}; DISPLAY=${SBE_TEST_DISPLAY:-vnc}
               VNC_DISPLAY=${SBE_TEST_VNC_DISPLAY:-31}
               SSH_PORT=${SBE_TEST_SSH_PORT:-2233}
               # SECBOOT=0 (default on first run) lets the guest enter Setup
               # to enroll SB keys. Once the keys are in the VARS flash, set
               # SECBOOT=1 to switch the CODE flash to the secure variant.
               if [[ ${SBE_SECURE_BOOT:-0} == 1 ]]; then
                   FIRE_CODE=$SB_CODE_DEFAULT; FIRE_VARS=$FIRE_VARS_DEFAULT
               else
                   FIRE_CODE=$FIRE_CODE_DEFAULT; FIRE_VARS=$FIRE_VARS_DEFAULT
               fi ;;
    *) echo "Unknown VM: $VM (expected sbe-build or sbe-test)" >&2; exit 1 ;;
esac
VARDIR="$STATE/$VM"
DISK="$VARDIR/disk.qcow2"
# Writable per-VM UEFI variable store, seeded from the template once.
EFI_VARS="$VARDIR/efi-$VM-vars.fd"
if [[ ! -f $EFI_VARS ]]; then
    cp "$FIRE_VARS" "$EFI_VARS"
fi
[[ -f $DISK ]] || { echo "Run install-secure-boot.sh first" >&2; exit 1; }
for f in "$FIRE_CODE" "$FIRE_VARS"; do
    [[ -r $f ]] || { echo "Missing OVMF firmware: $f (install or export the matching path)" >&2; exit 1; }
done

# ------------------------------------------------------------ TPM mode
# swtpm : back the tpm-tis device with an emulated TPM2 (swtpm daemon).
# host  : passthrough the host's real TPM (needs /dev/tpm0 owned by you).
# off   : no TPM device at all.
# auto  : 'host' when /dev/tpm0 is RW for this user, else 'off'.
HOST_TPM=${SBE_HOST_TPM:-/dev/tpm0}
# Prefer the bundled swtpm 0.11 + libtpms 0.11 (proven against QEMU 11);
# the distro swtpm 0.10 is protocol-incompatible with the QEMU emulator
# backend. Override with SBE_SWTPM_BIN if you have a working system swtpm.
TOOLS="$REPO/tools"
SWTPM_LD=""
SWTPM_BIN=${SBE_SWTPM_BIN:-}
if [[ -z $SWTPM_BIN ]]; then
    if [[ -x $TOOLS/swtpm/bin/swtpm ]]; then
        SWTPM_BIN=$TOOLS/swtpm/bin/swtpm
        SWTPM_LD=$TOOLS/tpmenv/lib
    else
        SWTPM_BIN=$(command -v swtpm || true)
    fi
fi
have_swtpm=0
[[ -n $SWTPM_BIN && -x $SWTPM_BIN ]] && have_swtpm=1

case "$TPM_MODE" in
    auto)
        if [[ -c $HOST_TPM && -r $HOST_TPM && -w $HOST_TPM ]]; then
            TPM_MODE=host
            echo "note: using host TPM passthrough ($HOST_TPM)"
        elif [[ $have_swtpm == 1 ]]; then
            TPM_MODE=swtpm
            echo "note: no writable $HOST_TPM; using emulated swtpm ($SWTPM_BIN)"
        else
            TPM_MODE=off
            echo "warning: no writable $HOST_TPM and no usable swtpm; using mode=off"
        fi ;;
    swtpm)
        [[ $have_swtpm == 1 ]] || { echo "SBE_TPM_MODE=swtpm but no usable swtpm found (looked in $TOOLS/swtpm/bin, tried SBE_SWTPM_BIN, \$PATH)" >&2; exit 1; } ;;
    host)
        [[ -c $HOST_TPM && -w $HOST_TPM ]] || { echo "SBE_TPM_MODE=host but $HOST_TPM is not writable for $(id -un) (sudo usermod -aG tss, or use auto/swtpm)" >&2; exit 1; } ;;
    off) : ;;
    *) echo "SBE_TPM_MODE must be auto|swtpm|host|off, got $TPM_MODE" >&2; exit 1 ;;
esac
CTRL=""
SWTPM_ENV=()
[[ -n $SWTPM_LD ]] && SWTPM_ENV=(LD_LIBRARY_PATH="$SWTPM_LD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}")
if [[ $TPM_MODE == swtpm ]]; then
    CTRL="$VARDIR/tpm/ctrl.sock"
    mkdir -p "$VARDIR/tpm/state"     # swtpm needs the state dir to pre-exist
    if ! kill -0 "$(cat "$VARDIR/tpm/swtpm.pid" 2>/dev/null || true)" 2>/dev/null; then
        rm -f "$CTRL"
        # Detach so the daemon outlives this script.
        setsid env "${SWTPM_ENV[@]}" "$SWTPM_BIN" socket --tpm2 \
            --ctrl type=unixio,path="$CTRL" \
            --tpmstate dir="$VARDIR/tpm/state" \
            --pid file="$VARDIR/tpm/swtpm.pid" \
            --log file="$VARDIR/tpm/swtpm.log",level="${SBE_SWTPM_LOG_LEVEL:-2}" \
            -d </dev/null >/dev/null 2>&1
        for _ in $(seq 1 20); do
            [[ -S $CTRL ]] && break
            sleep 0.25
        done
        [[ -S $CTRL ]] || {
            echo "swtpm did not create $CTRL; log:" >&2
            cat "$VARDIR/tpm/swtpm.log" >&2
            exit 1
        }
        echo "swtpm2 started (pid $(cat "$VARDIR/tpm/swtpm.pid"))"
    else
        echo "swtpm2 already running (pid $(cat "$VARDIR/tpm/swtpm.pid"))"
    fi
fi

QEMU_ARGS=(
    -name "$VM"
    -machine "q35,accel=kvm"
    -cpu host
    -smp "${SBE_CPUS:-4}"
    -m "${SBE_MEMORY:-4G}"
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$FIRE_CODE"
    -drive "if=pflash,format=raw,unit=1,file=$EFI_VARS"
    -drive "file=$DISK,if=virtio,format=qcow2,discard=unmap"
)
# Seed ISO only on first launch (nuageinit runs once as root at install time).
if [[ -f "$VARDIR/seed.iso" ]] && [[ ! -f "$VARDIR/.seed-used" ]]; then
    touch "$VARDIR/.seed-used"
    QEMU_ARGS+=(-drive "file=$VARDIR/seed.iso,media=cdrom,readonly=on")
fi
# Optional 4 GB scratch disk for GELI/GKUT2 experiments (SBE_SCRATCH_DISK=1).
# q35's root PCIe bus cannot hotplug, so it must be present at launch;
# the VM reuses its saved swtpm state on restart.
if [[ ${SBE_SCRATCH_DISK:-0} == 1 ]]; then
    [[ -f "$VARDIR/geli-scratch.img" ]] || {
        echo "creating 4G GELI scratch disk"
        qemu-img create -f qcow2 "$VARDIR/geli-scratch.img" 4G >/dev/null
    }
    QEMU_ARGS+=(-drive "file=$VARDIR/geli-scratch.img,if=none,id=scratch0" \
                -device "virtio-blk-pci,drive=scratch0")
fi
# Optional virtual FIDO2 security key (SBE_FIDO2_KEY=1), backed by libcanokey-qemu.
# It MUST hang off qemu-xhci: OVMF's UHCI driver only ever issues IN tokens for
# synchronous interrupt transfers, so CTAPHID reports could never be sent.
# Do not pre-create the key file: an empty file makes littlefs report a
# corrupted dir pair; QEMU/canokey fabricate it on first use.
if [[ ${SBE_FIDO2_KEY:-0} == 1 ]]; then
    CANOKEY_FILE=${SBE_CANOKEY_FILE:-$HOME/.canokey-file}
    QEMU_ARGS+=(-device "qemu-xhci,id=xhci" \
                -device "canokey,bus=xhci.0,file=$CANOKEY_FILE")
fi
QEMU_ARGS+=(
    -device virtio-rng-pci
    -netdev "user,id=net0,ipv6=off,hostfwd=tcp:127.0.0.1:$SSH_PORT-:22"
    -device virtio-net-pci,netdev=net0
    -chardev "socket,id=serial0,path=$VARDIR/serial.sock,server=on,wait=off,logfile=$VARDIR/serial.log,logappend=on"
    -serial chardev:serial0
    -qmp "unix:$VARDIR/qmp.sock,server=on,wait=off"
    -pidfile "$VARDIR/qemu.pid"
)
if [[ $TPM_MODE == swtpm ]]; then
    # QEMU >= 9 wires the emulator backend with -tpmdev, not -object.
    # The chardev MUST be swtpm's --ctrl socket: QEMU uses it as the
    # control channel and hands the data channel to swtpm via
    # CMD_SET_DATAFD (SCM_RIGHTS). See the TPM wiring comment at the top.
    # The FreeBSD driver probes tpm-tis by ACPI HID MSFT0101; use
    # tpm-tis, not tpm-crb (15.x GENERIC has no CRB driver).
    QEMU_ARGS+=(-chardev "socket,id=tpmsock,path=$CTRL" \
                -tpmdev "emulator,id=tpmdev0,chardev=tpmsock" \
                -device "tpm-tis,tpmdev=tpmdev0")
elif [[ $TPM_MODE == host ]]; then
    QEMU_ARGS+=(-tpmdev "passthrough,id=tpmdev0,path=$HOST_TPM" \
                -device "tpm-tis,tpmdev=tpmdev0")
fi
if [[ $DISPLAY == vnc ]]; then
    QEMU_ARGS+=(-vga none -device virtio-vga \
                -display "egl-headless,rendernode=${SBE_RENDER_NODE:-/dev/dri/renderD128}" \
                -vnc "127.0.0.1:$VNC_DISPLAY")
else
    QEMU_ARGS+=(-vga none -display none)
fi

# A stale QMP/pid pair from a crash must not be mistaken for a live VM.
if [[ -f $VARDIR/qemu.pid ]] && kill -0 "$(cat "$VARDIR/qemu.pid")" 2>/dev/null; then
    echo "$VM already running (pid $(cat "$VARDIR/qemu.pid"))" >&2
    exit 1
fi

cd "$VARDIR"   # external-data qcow2 backing files resolve against cwd
qemu-system-x86_64 -daemonize 2>"$VARDIR/qemu.log" "${QEMU_ARGS[@]}" || {
    cat "$VARDIR/qemu.log" >&2
    exit 1
}
echo "$VM started (pid $(cat "$VARDIR/qemu.pid"))"
echo "  SSH    127.0.0.1:$SSH_PORT   key $STATE/id_ed25519"
[[ $DISPLAY == vnc ]] && echo "  VNC    127.0.0.1:$VNC_DISPLAY (display $VNC_DISPLAY)"
echo "  serial $VARDIR/serial.log"
[[ $TPM_MODE == swtpm ]] && echo "  TPM    swtpm2 (ctrl $CTRL), state in $VARDIR/tpm/state"
[[ $TPM_MODE == host ]] && echo "  TPM    host passthrough $HOST_TPM"
