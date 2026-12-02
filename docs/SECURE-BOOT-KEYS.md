# Secure Boot keys: generate, sign, enroll

UEFI Secure Boot makes the firmware run only EFI images signed by a key in its
`db` (signature database). For this project the only UEFI-verified image is the
FreeBSD **loader** (`bootx64.efi` / `loader.efi`); the kernel is loaded natively
by the loader and is not UEFI-verified.

This guide covers: generate a key → sign the loader → enroll the key. The
key-generation, signing, and OVMF-enrollment commands below are **verified**;
vendor-firmware enrollment is device-specific guidance.

> Secure Boot is **optional** for TPM2 disk unlock. It strengthens the binding:
> PCR7 reflects the Secure Boot state, so the TPM key only releases when the
> enrolled, trusted boot path runs. If you skip Secure Boot, skip to
> `TPM2-UNLOCK.md`.

## 1. Generate a key pair

One self-signed certificate used as PK == KEK == db is fine for a lab/personal
machine (split them later if you want key rotation). Run on any machine with
OpenSSL (the build machine or the FreeBSD device):

```sh
openssl req -x509 -newkey rsa:2048 -keyout sb.key -out sb.pem \
    -days 3650 -sha256 -nodes -subj "/CN=VaultBSD-SecureBoot"
```

- `sb.key` — private key. **Keep it secret** (never commit it; `.gitignore`
  excludes `*.key`). You need it to sign future loader updates.
- `sb.pem` — public certificate. This is what you enroll in the firmware.

## 2. Sign the loader

Install `sbsigntools` (FreeBSD: `pkg install sbsigntools`; Debian/Ubuntu:
`apt install sbsigntools`). Sign **both** copies of the loader:

```sh
sbsign --key sb.key --cert sb.pem --output loader.efi.signed loader.efi
sbsign --key sb.key --cert sb.pem --output bootx64.efi.signed bootx64.efi
```

Verify the signature against your certificate:

```sh
sbverify --cert sb.pem loader.efi.signed     # → "Signature verification OK"
```

Deploy the signed images (back up the originals first — see `INSTALL.md` §4):

```sh
sudo install -m 0755 loader.efi.signed   /boot/loader.efi
sudo install -m 0755 bootx64.efi.signed  /boot/efi/EFI/BOOT/bootx64.efi
```

> Any loader rebuild/update must be re-signed, or Secure Boot will refuse it.

## 3. Enroll the certificate (PK / KEK / db)

Enrollment puts `sb.pem` into the firmware's `PK`, `KEK`, and `db`. The method
depends on your firmware.

### 3a. OVMF / QEMU (verified)

Use the host-side tool (writes an enrolled copy of the VARS flash; never edits
the input):

```sh
python3 tools/make-secure-vars.py INPUT_VARS.fd sb.pem OUTPUT_VARS.fd
python3 tools/make-secure-vars.py --self-check    # asserts PK/KEK/db + cert round-trip
```

Then stop the VM, replace its VARS file with `OUTPUT_VARS.fd`, and launch with
the secboot firmware (`SBE_SECURE_BOOT=1` in the lab). Verified result: the
signed loader boots; an unsigned loader is refused
(`BdsDxe ... Access Denied -- rejected probably by Secure Boot`).

### 3b. Vendor firmware (real hardware) — guidance

Most physical machines enroll keys through the firmware setup UI:

1. Reboot into firmware setup (usually Del / F2 / F10 / Esc).
2. Find **Secure Boot** → set **Custom Mode** (or "Clear factory keys" /
   "Restore factory keys" to enter **Setup Mode**). The exact wording varies by
   vendor (ASUS, Dell, HP, Lenovo…).
3. Enroll `sb.pem` (copy it to a FAT32 USB stick the firmware can read) as:
   - **PK** (Platform Key),
   - **KEK** (Key Exchange Key),
   - **db** (Signature Database).
   Many UIs have "Enroll key from file" / "Append key" per database.
4. Save & exit. Secure Boot is now enforced with your key.

Some firmware locks custom-key enrollment; check your vendor's documentation.
If the firmware exposes writable EFI variables from the OS (Setup Mode /
custom permission), the `efitools` package provides `efi-updatevar`:

```sh
# Guidance — requires firmware that permits OS-side variable writes:
sudo efi-updatevar -f sb.pem db
sudo efi-updatevar -f sb.pem KEK
sudo efi-updatevar -f sb.pem PK
```

> Enroll **PK last** (it switches the firmware out of Setup Mode). These
> OS-side commands are firmware-dependent and not universally supported; the
> setup-UI path is the reliable one.

## 4. Re-provision TPM2 after enrolling (important)

Enrolling keys changes **PCR7** (the Secure Boot policy measurement). The TPM2
key policy was baked against the old PCR7, so after enrollment the disk will
**not** auto-unlock until you re-provision:

```sh
# Clear the TPM (setup_gkut2.py is one-shot per TPM), then re-provision on the
# now-enrolled boot path. See TPM2-UNLOCK.md "Re-provisioning".
```

Provision **after** Secure Boot is enrolled and the final loader is in place, so
the PCR policy matches the trusted boot you will actually use.

## 5. Verify enforcement

- Signed loader boots normally.
- Negative test: temporarily replace `bootx64.efi` with an **unsigned** copy and
  reboot — the firmware must refuse it (`Access Denied`, falls through to
  PXE/shell). Restore the signed loader afterwards (boot with Secure Boot
  disabled if you need to recover, then re-install the signed image).