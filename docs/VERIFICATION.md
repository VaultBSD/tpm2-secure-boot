# Verification record

What was actually run, on a **clean FreeBSD 15.1-RELEASE** system (a fresh QEMU
VM from the official `BASIC-CLOUDINIT-ufs` image, with a virtual TPM2), following
the documented commands. This is the evidence behind the README status table.

## Environment

- Guest: FreeBSD 15.1-RELEASE amd64, fresh install, `releng/15.1` source.
- Firmware: OVMF (plain and `secboot`), virtual TPM2 via `swtpm` 0.11 + QEMU
  `tpm-tis`. (Real-hardware specifics are called out in `INSTALL.md` §0.)
- Host: Linux + KVM, QEMU 11.1.4 (built with `--enable-canokey` for the FIDO2
  tests), `sbsigntools`, `virt-firmware` (via `uvx`).

## Proven steps and results

| Step | Command(s) | Result |
|---|---|---|
| Patch applies | `apply_patch.py --target-dir=/usr/src` | marker file created; anchors hold on `stable/15`, `releng/15.1`, `releng/15.2`, `main` (`lab/check_branches.py`) |
| 4-target VM matrix (`releng/15.1`, `releng/15.2`, `stable/15`, `main`/`current-16`) | `portlint -AC` (`looks fine.`), `stage-qa`, `check-plist`, `package`, `pkg add`, clean `/usr/src` `buildkernel` + all 4 EFI loaders (`loader_lua`, `loader_4th`, `loader_simp`, `loader_ia32`), and unattended composite `TPM2 + FIDO2` boot (`UsedKey: 1`) | ✅ verified in QEMU across `15.1-RELEASE`, `15.2-RC1`, `15.2-STABLE`, and `16.0-CURRENT` |
| Ports publisher onboarding | `VaultBSD/ports-publisher` (`repos.json`) | `VaultBSD/tpm2-secure-boot` enabled across `releng-15.1`, `releng-15.2`, `stable-15`, `current-16` |
| Build world | `bmake buildworld -j4` | OK (~48 min on 4 vCPU) |
| Build kernel | `bmake buildkernel KERNCONF=GENERIC` | OK, 0 errors (`device tpm` + `options GKUT2`, hardened `gkut2cpm.c`) |
| Build loader | `cd stand/efi && bmake -j4` | All 4 EFI loaders (`loader_lua`, `loader_4th`, `loader_simp`, `loader_ia32`) build with 0 errors |
| Host unit tests | `make -C patch/test test` + `test_tpm_salted` (`swtpm`) | `ALL CRYPTO/CBOR TESTS PASSED`; 2-session `Tpm2EncryptDecryptEx` verified for 0B & 32B `userAuth` |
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
| **FIDO2 provisioning** | `gkut2-fido2-provision` (`libfido2`, `hmac-secret` default + `largeblob`) | 70-byte credential, blobs under `gkut2/fido2/` (`cred_id`, `rp_id`, `iv2`, `key.enc`, `key.mac`, `scheme`, `kdf`, `salt2`) |
| **Composite `AND` (`hmac-secret`)** | `setup_gkut2.py --geom vtbd1 --keyno 1 --fido2 --require-both` | Both present: `FIDO2: key released`, marker matched, `UsedKey: 1`; hide TPM2 or FIDO2: composite banner + recovery passphrase → `UsedKey: 0` |
| **Composite `AND` + `clientPin`** | `fido2-token -S`, `--fido2-pin 1234` (`pinUvAuthProtocol2`) | Prompts `FIDO2 PIN: `, PIN unlock → `FIDO2: key released`, marker matched, `UsedKey: 1` |
| **`OR` fallback (`largeblob`)** | `setup_gkut2.py --geom vtbd1 --keyno 1 --fido2 --fido2-scheme largeblob` | TPM2 present → unattended `UsedKey: 1`; `geli_key.enc` hidden → FIDO2 `largeBlobKey` unlocks `UsedKey: 1` |
| **Encrypted root (`sbe-geliroot`)** | `vtbd0p2` (`geli init -b -g`), `--require-both` | Both present: unattended encrypted root boot (`ufs:/dev/vtbd0p2.eli`, `UsedKey: 1`, `kenv` sanitized); no USB `canokey`: composite banner + `Enter passphrase for disk0p2::` → `UsedKey: 0` |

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
7. `setup_gkut2.py` wiped the key file with append-mode `open(..., 'ab')`
   **before** `geli setkey`. Append ignores `seek(0)`, so the file grew to
   128 bytes and `geli` (which hashes the whole key file) installed a User Key
   the loader could never reproduce → the GELI volume never auto-attached.
   Fixed: wipe after `setkey`, with truncate.
8. canokey-qemu's `USBD_ConfigurationDescriptor()` reported a length including
   the disabled keyboard interface (159 vs the real 127). OVMF rejected the
   descriptor and never configured the HID endpoints → `lab/build-qemu.sh`
   patches it to report the real `wTotalLength`.
9. OVMF's UHCI driver hardcodes IN for synchronous interrupt transfers, so
   CTAPHID OUT reports are impossible on `-usb`/UHCI → the lab wires the key to
   `qemu-xhci` (`SBE_FIDO2_KEY=1`).
10. A hard QEMU quit (`qmp quit`) without a guest shutdown left the msdosfs ESP
    with a **0-byte `bootx64.efi`** → `lab/factory-reset.sh` now shuts the guest
    down over SSH first.
11. Non-root GELI volumes need the **BOOT flag** and `geom_eli_load="YES"` to
    auto-attach at boot; without them `g_eli_taste()` returns early and the
    key-release looks like a failure → documented in `TPM2-UNLOCK.md`.

## Not yet proven here

- **Physical hardware** (no device access): the CRB/TIS driver limit is verified
  from the 15.1 source; your firmware's TPM interface and Secure Boot
  key-enrollment flexibility must be confirmed on-device (`INSTALL.md` §0).
- **Physical FIDO2 token**: proven with the emulated CanoKey (`ENABLE_DUMB_DONGLE`
  build) including `hmac-secret`, `clientPin` (`pinUvAuthProtocol2`), and
  `largeBlobKey`; physical tokens add manual touch timing.
- **Full custom installer media** build: the `bsdinstall` hook mechanism is
  verified from source; the end-to-end custom-media recipe is a design guide.