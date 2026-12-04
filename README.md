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

## Releasing & Publishing FreeBSD Ports

- **Port origin(s) in `VaultBSD/ports`:** `security/tpm2-secure-boot`
- **Published target coverage (`poudriere/pkglist`):** `all` (`releng-15.1`, `releng-15.2`, `stable-15`, `current-16`)

This repository contains only source code and release tags (`vX.Y.Z`). Port definitions (`Makefile`, `distinfo`, `pkg-plist`) live in [`VaultBSD/ports`](https://github.com/VaultBSD/ports), and [`VaultBSD/ports-publisher`](https://github.com/VaultBSD/ports-publisher) builds the overlay packages with `poudriere` on the FreeBSD builder (`[self-hosted, freebsd, poudriere]`), signs the `pkg` catalogue with **ML-DSA-87**, and publishes atomically to Cloudflare R2 (`https://ports.vaultbsd.org/`).

### One-Time Builder Prerequisites

1. `VaultBSD/ports-publisher` (`main` branch) must have secrets `PKG_SIGNING_KEY`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `PORTS_REPO_TOKEN` (`Contents: Read-only` on `VaultBSD/ports`) and repository variables `CLOUDFLARE_ACCOUNT_ID` and `R2_BUCKET`.
2. Bootstrap the `poudriere` jails and base ports trees once on the FreeBSD builder (idempotent; first run builds world from `src.git` per target):

   ```sh
   gh workflow run setup-builder.yml -R VaultBSD/ports-publisher --ref main -f ports_ref=main
   ```

### End-to-End Release Flow (Source Update -> Published Package)

1. **Merge source changes and push a release tag in this repository**

   ```sh
   git tag v0.1.1
   git push origin v0.1.1
   ```

2. **Bump the port and regenerate `distinfo` in `VaultBSD/ports`**

   Trigger the manual `bump.yml` workflow (runs on the FreeBSD builder because `make makesum` needs `/usr/ports`, then opens a PR in `VaultBSD/ports`):

   ```sh
   gh workflow run bump.yml -R VaultBSD/ports \
     -f origin=security/tpm2-secure-boot \
     -f tag=v0.1.1
   ```

   Or run locally on a FreeBSD host inside a checkout of `VaultBSD/ports`:

   ```sh
   sh scripts/bump-port.sh security/tpm2-secure-boot v0.1.1
   ```

3. **Review and merge the PR in `VaultBSD/ports`**

   Confirm `Check ports tree` (`check.yml`) passes on the PR, review the `Makefile`/`distinfo`/`pkg-plist` diff, and merge into `main`.

4. **Build, sign, and publish with `VaultBSD/ports-publisher` (`publish.yml`)**

   Always run `publish.yml` against `VaultBSD/ports-publisher` `main` (all builds run on `[self-hosted, freebsd, poudriere]`):

   - **Dry run (build and ML-DSA-87 sign without uploading to R2):**

     ```sh
     gh workflow run publish.yml -R VaultBSD/ports-publisher --ref main \
       -f target=releng-15.1 \
       -f ports_ref=main \
       -f publish=false
     ```

   - **Real publish to `https://ports.vaultbsd.org/` (all enabled targets, or replace `all` with `releng-15.1`):**

     ```sh
     gh workflow run publish.yml -R VaultBSD/ports-publisher --ref main \
       -f target=all \
       -f ports_ref=main \
       -f publish=true \
       -f refresh_jails=false \
       -f allow_partial=false
     ```

   - **Monitor the workflow run from the CLI:**

     ```sh
     gh run list -R VaultBSD/ports-publisher -w publish.yml -L 5
     gh run watch -R VaultBSD/ports-publisher
     ```

   **`publish.yml` inputs:**

   | Input | Default | Purpose |
   | --- | --- | --- |
   | `target` | `all` | Target to build (`all`, `releng-15.1`, `releng-15.2`, `stable-15`, `current-16`) |
   | `ports_ref` | `main` | Branch, tag, or commit SHA in `VaultBSD/ports` to check out |
   | `publish` | `true` | Upload to R2 (`false` performs a build-and-sign dry run only) |
   | `refresh_jails` | `false` | Update base ports trees and rebuild poudriere jails from `src.git` before building (slow) |
   | `allow_partial` | `false` | Continue publishing even if some listed origins fail or are missing (prunes them from R2) |

   Per target, `scripts/build-target.sh` mounts `VaultBSD/ports` as `-O vaultbsd-overlay`, runs `poudriere bulk`, keeps only VaultBSD `.pkg` files, and signs with `pkg repo ... mldsa:<PKG_SIGNING_KEY>`. When `publish=true`, `scripts/publish-r2.sh` validates the `$PKGSIGN:mldsa$` signature headers, syncs `All/*.pkg` first, uploads the signed catalogue with `meta.conf` last, and prunes stale `.pkg` files.

5. **Verify on a FreeBSD host**

   ```sh
   pkg update && pkg upgrade
   ```

### Adding & Publishing a New Port

1. Tag the new source repository release (e.g. `v0.1.0`).
2. Add `<category>/<port>/` (`Makefile` using `USE_GITHUB=yes`, `GH_ACCOUNT=VaultBSD`, `GH_TAGNAME=v${DISTVERSION}`, `pkg-descr`, `pkg-plist`, and `distinfo` generated on FreeBSD with `sh scripts/bump-port.sh --resum <category>/<port>`).
3. Register `<category>/<port>` (optionally `@flavor` and `!target,...` exclusions) in `poudriere/pkglist` inside `VaultBSD/ports`.
4. Run `sh scripts/check-tree.sh` and push your branch as a PR in `VaultBSD/ports`.
5. Run a **dry-run build** pointing at your PR branch (`ports_ref=<pr-branch>`) before merging:

   ```sh
   gh workflow run publish.yml -R VaultBSD/ports-publisher --ref main \
     -f target=releng-15.1 \
     -f ports_ref=<pr-branch> \
     -f publish=false
   ```

6. Once the dry run passes, merge the PR into `VaultBSD/ports` `main` and publish to R2:

   ```sh
   gh workflow run publish.yml -R VaultBSD/ports-publisher --ref main \
     -f target=all \
     -f ports_ref=main \
     -f publish=true
   ```
