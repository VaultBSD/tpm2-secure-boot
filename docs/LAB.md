# QEMU lab — reproduce the verification without hardware

This lab runs two FreeBSD 15.1 VMs: a **build** VM (compiles kernel + loader)
and a **test** VM (OVMF Secure Boot firmware + a virtual TPM2). It is how the
results in the README were verified. You need a Linux host with KVM, QEMU
(≥ 8, tested with 11), OVMF, and `swtpm`/`libtpms`.

## Requirements

- Host tools: `curl xz qemu-img ssh-keygen python3 xorriso git`, QEMU with KVM,
  OVMF (`OVMF_CODE.4m.fd`, `OVMF_CODE.secboot.4m.fd`, `OVMF_VARS.4m.fd`).
- **swtpm 0.11 + libtpms 0.11.** The distro swtpm 0.10 is protocol-incompatible
  with the QEMU 11 `tpm-emulator` backend (missing `PTM_CAP_*` /
  `TPMPROP_TPM2_BUFFER_MAX`). Build 0.11 from source
  (<https://github.com/stefanberger/swtpm>, <https://github.com/stefanberger/libtpms>)
  and either install it on `$PATH` or point `SBE_SWTPM_BIN` at it (set
  `LD_LIBRARY_PATH` to its libtpms). The scripts auto-detect a bundled
  `tools/swtpm/bin/swtpm` + `tools/tpmenv/lib` if present, else fall back to
  `$PATH`.
- **QEMU with `canokey` (for FIDO2 testing).** Distro QEMU is usually built
  without `--enable-canokey`. Build a QEMU with all project features (KVM, TPM
  emulator, canokey/FIDO2, egl-headless, VNC, libusb, slirp) in one command:

  ```sh
  ./build-qemu.sh                       # installs to /usr/local (uses sudo)
  # or to a user prefix, no sudo:
  SKIP_DEPS=1 PREFIX="$HOME/.local" ./build-qemu.sh
  export PATH="$HOME/.local/bin:$PATH"  # shadow the distro QEMU
  ```

  It builds `libcanokey-qemu` first, then QEMU against it (and patches a
  canokey config-descriptor length bug that otherwise stops OVMF from
  configuring the HID endpoints). Check support with
  `qemu-system-x86_64 -device canokey,help`. See `docs/FIDO2-DESIGN.md` §9.

  Attach the key with `SBE_FIDO2_KEY=1` (it hangs off `qemu-xhci`; OVMF's UHCI
  driver cannot send CTAPHID reports):

  ```sh
  SBE_FIDO2_KEY=1 SBE_SCRATCH_DISK=1 ./run-secure-boot.sh sbe-test
  ```

## Setup

```sh
cd lab
./install-secure-boot.sh        # downloads the base image (once), creates both VMs
./run-secure-boot.sh sbe-build  # SSH 127.0.0.1:2232
./run-secure-boot.sh sbe-test   # SSH 127.0.0.1:2233, VNC :31, virtual TPM
./run-guest.sh sbe-test 'uname -a'
./verify-guest-tpm.sh sbe-test  # checks /dev/tpm0, tpm2-tools, kenv hooks
```

State (disks, seeds, OVMF VARS, TPM state, SSH key) lives in `.qemu/` at the
repo root (gitignored). The base image SHA256 is verified on download.

## TPM wiring (the important detail)

QEMU's `tpm-emulator` backend uses its `-chardev socket` as the PTM **control**
channel and hands the data channel to swtpm via `CMD_SET_DATAFD`. The correct
form (implemented by `run-secure-boot.sh`):

```sh
swtpm socket --tpm2 --ctrl type=unixio,path=$CTRL --tpmstate dir=... -d
qemu-system-x86_64 -chardev socket,id=tpmsock,path=$CTRL \
    -tpmdev emulator,id=tpmdev0,chardev=tpmsock -device tpm-tis,tpmdev=tpmdev0
```

Do **not** add `--server` or `--flags not-need-init` — either deadlocks OVMF
before the first serial byte.

## Environment overrides

| Variable | Default | Effect |
|---|---|---|
| `SBE_SECURE_BOOT` | `0` | `1` → boot `sbe-test` with `OVMF_CODE.secboot.4m.fd` |
| `SBE_TPM_MODE` | `auto` | `auto`/`swtpm`/`host`/`off` (`host` needs writable `/dev/tpm0`) |
| `SBE_SWTPM_BIN` | bundled/`$PATH` | override the swtpm binary |
| `SBE_SCRATCH_DISK` | `0` | `1` → attach a 4 GB scratch disk for GELI experiments |

## Reproduce the full flow

1. Build kernel + loader in `sbe-build` (see `docs/INSTALL.md` §2–3). **For OVMF,
   build the loader with `LOADER_GKUT2_IGNORE_MORC_ERROR=yes` in `/etc/src.conf`**
   (OVMF lacks the MORC variable; see `docs/INSTALL.md` §3).
2. Install them in `sbe-test`, provision a GELI volume on the scratch disk
   (`docs/TPM2-UNLOCK.md`), reboot, verify the marker chain.
3. Enroll Secure Boot keys: `tools/make-secure-vars.py --self-check`, then
   enroll into a copy of the live VARS and relaunch with `SBE_SECURE_BOOT=1`
   (`docs/SECURE-BOOT-KEYS.md`). Re-provision afterwards (PCR7 changes).
4. Negative test: replace `bootx64.efi` with an unsigned loader → firmware
   refuses (`Access Denied`); recover by relaunching with `SBE_SECURE_BOOT=0`.

## Reset

```sh
./factory-reset.sh sbe-test     # wipe the virtual TPM + relaunch (re-provision after!)
./stop-swtpm.sh sbe-test        # stop only the swtpm daemon
```

> Abrupt VM kills can corrupt the msdosfs ESP. Prefer graceful
> `shutdown -p now`; if the ESP drops to single-user, repair via the serial
> console with `fsck_msdosfs -y /dev/gpt/efiboot0`.