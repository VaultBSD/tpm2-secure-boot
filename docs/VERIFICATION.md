# Verification record

What was actually run, on a **clean FreeBSD 15.1-RELEASE** system (a fresh QEMU
VM from the official `BASIC-CLOUDINIT-ufs` image, with a virtual TPM2), following
the documented commands. This is the evidence behind the README status table.

## Environment

- Guest: FreeBSD 15.1-RELEASE amd64, fresh install, `releng/15.1` source.
- Firmware: OVMF (plain and `secboot`), virtual TPM2 via `swtpm` 0.11 + QEMU
  `tpm-tis`. (Real-hardware specifics are called out in `INSTALL.md` §0.)
- Host: Linux + KVM, QEMU 11, `sbsigntools`, `virt-firmware` (via `uvx`).

## Proven steps and results

| Step | Command(s) | Result |
|---|---|---|
| Patch applies | `apply_patch.py --target-dir=/usr/src` | marker file created; anchors hold on stable/15, releng/15.1, releng/15.2 (`lab/check_branches.py`) |
| Build world | `bmake buildworld -j4` | OK (~48 min on 4 vCPU) |
| Build kernel | `bmake buildkernel KERNCONF=GENERIC` | OK, 0 errors (`device tpm` + `options GKUT2`) |
| Build loader | `cd stand/efi/loader && bmake` | `loader_lua.efi`, 0 errors, **51 `gkut2` symbols** |
| Install | `installkernel INSTKERNNAME=gkut2` + swap kernel + install loader | OK |
| Patched system boots | reboot | `tpmtis0 … FIFO mode`, `/dev/tpm0`, `GKUT2 … was not used - OK` (graceful, pre-provision) |
| Provision fresh volume | `geli label/attach` + `setup_gkut2.py --geom=md0` | `Success!`, 7 ESP blobs + marker |
| **TPM2 auto-unlock (fresh)** | reboot | `GKUT2 rootfs marker found and matching - we are done.` (loader + kernel), no TPM error |
| **Already-encrypted, keep passphrase** | `setup_gkut2.py --geom=md1 --keyno 1` | `Success!`; recovery passphrase (slot 0) still attaches (`RECOVERY_OK`); TPM key (slot 1) released at boot (marker chain passes) |
| Independent TPM key release | `tpm2_load` + policy session + `tpm2_encryptdecrypt` | unwrapped key recomputes the marker → `MATCH` |
| Secure Boot key gen + sign | `openssl req -x509`, `sbsign`, `sbverify` | `Signature verification OK` |
| Secure Boot enrollment (OVMF) | `tools/make-secure-vars.py` | `--self-check` PASS; PK/KEK/db enrolled, cert round-trips |
| **Secure Boot enforcement** | `SBE_SECURE_BOOT=1` | signed loader boots; **unsigned refused**: `BdsDxe … Access Denied -- rejected probably by Secure Boot` |
| PCR7 binds Secure Boot | enroll keys → reboot | `Tpm2EncryptDecrypt … 99d` (POLICY_FAIL) until re-provisioned under the enrolled state |
| Consecutive boots | 2× reboot under Secure Boot | marker chain passes both times |

## Issues found by the clean test (and fixed in the docs)

1. `bmake kernel` also runs `installkernel` and trips the PkgBase safety check →
   docs use `buildkernel` (build only) + a separate `installkernel INSTKERNNAME=gkut2`.
2. The standalone loader needs the full header/library sysroot → a one-time
   `buildworld` is required first (`includes`/`build-tools` alone are insufficient).
3. The default loader build produces `loader_lua.efi` (not `loader.efi`) → docs
   reference the actual artifact.
4. OVMF lacks the `MemoryOverwriteRequestControl` variable; the loader aborts
   early unless built with `LOADER_GKUT2_IGNORE_MORC_ERROR=yes` → documented for
   VM users (real firmware has MORC).
5. Provisioning **before** finalizing the loader breaks PCR4 → docs stress
   "provision after the final loader/firmware/Secure-Boot state is settled".
6. `setup_gkut2.py` is one-shot per TPM (`tpm2_clear` with no auth) →
   re-provisioning requires clearing the TPM first; documented.

## Not yet proven here

- **Physical hardware** (no device access): the CRB/TIS driver limit is verified
  from the 15.1 source; your firmware's TPM interface and Secure Boot
  key-enrollment flexibility must be confirmed on-device (`INSTALL.md` §0).
- **GELI root** boot-device auto-unlock on a installed encrypted root: the
  key-release, derivation, and marker chain are proven; deploying an encrypted
  root and confirming the loader unlocks it at boot is the remaining deployment
  step (`TPM2-UNLOCK.md` Case C, `INSTALLER-INTEGRATION.md`).
- **Full custom installer media** build: the `bsdinstall` hook mechanism is
  verified from source; the end-to-end custom-media recipe is a design guide.