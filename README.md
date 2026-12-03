# VaultBSD TPM2 Secure Boot

Automatic, unattended unlock of **GELI-encrypted FreeBSD disks** using a **TPM2**
chip, optionally combined with **UEFI Secure Boot**. The GELI key is wrapped by
a TPM2 storage key that is only released when the firmware's measured boot state
(PCR policy) matches — so the disk unlocks itself on a trusted boot, and stays
locked if the boot path is tampered with.

Built on the **GKUT2** patch (*GELI Key Using TPM2*) by sadaszewski, ported to
FreeBSD 15.x / 16-CURRENT and verified end-to-end across `releng/15.1`,
`releng/15.2`, `stable/15`, and `main` (`current/16`).

> **New to FreeBSD?** Start with the illustrated, step-by-step
> [**Tutorial**](docs/TUTORIAL.md): install FreeBSD on an encrypted disk, then
> add TPM2 auto-unlock, a FIDO2 security key, and a passphrase recovery path —
> with screenshots of every screen you will see.

```
UEFI firmware (measures boot into TPM PCRs)
  └─ signed FreeBSD loader.efi  ── releases GELI key from TPM2 if PCR policy matches
       └─ GELI-encrypted root unlocks automatically (no passphrase prompt)
            └─ kernel re-verifies a nonce/marker binding, then wipes the key
```

## Status (verified across FreeBSD 15.1, 15.2, 15-STABLE, and 16-CURRENT)

| Capability | State |
|---|---|
| Patch applies to stable/15, releng/15.1, releng/15.2, main (current/16) | ✅ verified (`lab/check_branches.py`) |
| Kernel + all 4 EFI loader flavors build + runtime composite unlock | ✅ verified in QEMU on 15.1, 15.2-RC1, 15.2-STABLE, 16.0-CURRENT |
| TPM2 releases GELI key (`sha256:0,2,4,7,8`, ECC P-256 primary, salted response encryption) | ✅ verified |
| Loader → kernel marker/nonce chain & `kenv` sanitization | ✅ verified (`timingsafe_bcmp`) |
| UEFI Secure Boot: signed loader accepted, unsigned rejected | ✅ verified (OVMF) |
| PCR policy binds Secure Boot state (PCR7) | ✅ verified |
| Mandatory composite unlock (**TPM2 AND FIDO2** XOR-split, `--require-both`) | ✅ verified in QEMU (`sbe-clean` + encrypted root) |
| FIDO2 factor (`hmac-secret` default, `clientPin` prompt, `largeBlobKey`, `hkdf-v1`) | ✅ verified in QEMU (`docs/FIDO2-DESIGN.md`) |
| **GELI-encrypted root** auto-unlock (`geli -b -g`, unattended + recovery fallback) | ✅ verified in QEMU (`sbe-geliroot`); real hardware deploy per `docs/INSTALL.md` |
| Recovery passphrase fallback with clear single/composite banner | ✅ verified |

> **Hardware note:** FreeBSD 15.1's kernel `tpm(4)` driver is **TIS/FIFO-only**
> (ACPI `MSFT0101`). The boot-time unlock works with any TPM the firmware exposes
> (it uses `EFI_TCG2_PROTOCOL`), but *provisioning* needs `/dev/tpm0`. If your
> device uses a **CRB** TPM (`MSFT0102`), switch the firmware TPM interface to
> FIFO/TIS first. See `docs/INSTALL.md` §0.

## Documentation

| Guide | What it covers |
|---|---|
| [docs/TUTORIAL.md](docs/TUTORIAL.md) | **Illustrated beginner tutorial**: encrypted install + TPM2 + FIDO2 + recovery, with screenshots |
| [docs/INSTALL.md](docs/INSTALL.md) | Install on a real FreeBSD 15.1 device, step by step (beginner friendly) |
| [docs/SECURE-BOOT-KEYS.md](docs/SECURE-BOOT-KEYS.md) | Generate Secure Boot keys, sign the loader, enroll PK/KEK/db |
| [docs/TPM2-UNLOCK.md](docs/TPM2-UNLOCK.md) | Configure TPM2 unlock — fresh **and already-encrypted** disks, recovery |
| [docs/INSTALLER-INTEGRATION.md](docs/INSTALLER-INTEGRATION.md) | Wire this into `bsdinstall` so it is configured during installation |
| [docs/FIDO2-DESIGN.md](docs/FIDO2-DESIGN.md) | FIDO2 + composite `TPM2 AND FIDO2` design (`hmac-secret`, `clientPin`, `largeBlobKey`, `hkdf-v1`) |
| [docs/LAB.md](docs/LAB.md) | Reproduce everything in QEMU with a virtual TPM (no hardware needed) |
| [docs/VERIFICATION.md](docs/VERIFICATION.md) | Exactly what was run on a clean FreeBSD 15.1 system, and the results |

## Quick start (already-encrypted disk, post-install)

```sh
# 1. Build + install the patched kernel and loader (docs/INSTALL.md)
# 2. Wrap your existing GELI key with TPM2, keeping a recovery passphrase:
sudo python3 patch/script/setup_gkut2.py --geom=ada0      # see docs/TPM2-UNLOCK.md
# 3. Reboot — the disk unlocks itself on a trusted boot.
```

## Repository layout

```
patch/     GKUT2 source patch (BSD-2-Clause, © sadaszewski) + setup_gkut2.py
tools/     make-secure-vars.py — OVMF Secure Boot key enrollment (lab)
docs/      the guides above
lab/       QEMU scripts to reproduce the verification with a virtual TPM
```

## License

BSD 2-Clause. The GKUT2 patch is © 2022 sadaszewski; tools, documentation and
lab scripts © 2026 VaultBSD contributors. See [LICENSE](LICENSE).

## Safety

- **Always keep a recovery passphrase** in a separate GELI key slot. A changed
  firmware, cleared TPM, or broken PCR policy otherwise locks you out.
- Test on a spare disk / VM before touching a production root filesystem.
- Provisioning clears the TPM by default; pass `--save-tpm-auth <path>` and reuse `--no-clear --owner-auth-file <path>` when re-baking PCRs without clearing other TPM objects.

## FreeBSD package

The FreeBSD port (`security/tpm2-secure-boot`) now lives in the VaultBSD/ports tree, is built with poudriere and published to the VaultBSD pkg repository (https://ports.vaultbsd.org/README.md). This repository contains only the source/patch tooling.
