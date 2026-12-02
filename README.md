# VaultBSD TPM2 Secure Boot

Automatic, unattended unlock of **GELI-encrypted FreeBSD disks** using a **TPM2**
chip, optionally combined with **UEFI Secure Boot**. The GELI key is wrapped by
a TPM2 storage key that is only released when the firmware's measured boot state
(PCR policy) matches — so the disk unlocks itself on a trusted boot, and stays
locked if the boot path is tampered with.

Built on the **GKUT2** patch (*GELI Key Using TPM2*) by sadaszewski, ported to
FreeBSD 15.x and verified end-to-end on FreeBSD 15.1.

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

## Status (verified on FreeBSD 15.1)

| Capability | State |
|---|---|
| Patch applies to stable/15, releng/15.1, releng/15.2 | ✅ verified |
| Kernel + EFI loader build on 15.1 | ✅ verified (zero errors) |
| TPM2 releases the GELI key (PCR policy `sha256:0,2,4,7,8`) | ✅ verified |
| Loader → kernel marker/nonce chain, consecutive boots | ✅ verified |
| UEFI Secure Boot: signed loader accepted, unsigned rejected | ✅ verified (OVMF) |
| PCR policy binds Secure Boot state (PCR7) | ✅ verified |
| GELI **root** auto-unlock on a physical device | ⏳ deploy per `docs/INSTALL.md` |
| FIDO2 security key as a second unlock factor | ✅ verified in QEMU (`docs/FIDO2-DESIGN.md`) |
| Recovery passphrase fallback with a friendly loader banner | ✅ verified |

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
| [docs/FIDO2-DESIGN.md](docs/FIDO2-DESIGN.md) | FIDO2 unlock factor: `largeBlobKey` design, provisioning, QEMU test recipe |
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
- Provisioning is **one-shot per TPM** (it clears the TPM); re-provision only
  after deliberately clearing it.