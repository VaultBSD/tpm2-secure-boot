# Configure TPM2 disk unlock

This wraps a GELI key with a TPM2 storage key so the disk unlocks automatically
on a trusted boot. Two cases: a **new** GELI volume, and an **already-encrypted**
disk (where you keep your passphrase as recovery).

Prerequisites: the patched kernel + loader are installed and booting
(`INSTALL.md`), `/dev/tpm0` exists, and `tpm2-tools` + `python3` are installed
(`pkg install tpm2-tools python3`).

> **How it works:** `setup_gkut2.py` generates a random GELI key, wraps it with a
> TPM2 key whose release is gated by a PCR policy (`sha256:0,2,4,7,8` by default),
> writes the wrapped blobs to the ESP (`/boot/efi/EFI/freebsd/gkut2/`), and sets
> that key on the GELI provider. At boot the loader asks the TPM to release the
> key (only if the measured boot state matches) and unlocks GELI with it.

> **Order matters:** PCR4 is the hash of the loader image. **Install the final
> loader (and settle firmware / Secure Boot) BEFORE provisioning.** If you change
> the loader or firmware afterwards, the policy no longer matches and you must
> re-provision (see "Re-provisioning" below).

## Case A — new GELI volume (e.g. a spare disk / test volume)

```sh
# 1. Create a GELI volume on the spare provider (example: ada1).
openssl rand -hex 16 > /tmp/gsp                 # temporary passphrase
sudo geli label -l 256 -i 1000 -J /tmp/gsp /dev/ada1
sudo geli attach -j /tmp/gsp /dev/ada1          # ada1.eli ACTIVE

# 2. Provision: wrap a fresh key with TPM2, replace key slot 0.
sudo python3 /path/to/patch/script/setup_gkut2.py --geom=ada1
#    → "Success!"  (7 blobs on the ESP + /.gkut2_rootfs_marker)

# 3. Reboot and verify.
sudo reboot
```

After reboot:

```sh
dmesg | grep GKUT2
# want: "GKUT2 rootfs marker found and matching - we are done."
```

> A *non-root* data volume only auto-attaches at boot if it has the GELI **BOOT
> flag** (`geli init -b`, or `geli configure -b /dev/…`) and `geom_eli_load="YES"`
> is in `/boot/loader.conf` — `g_eli_taste()` skips providers without the flag.
> The marker chain passing proves the key was released. For automatic
> **boot-time** unlock of the root, see Case C.

## Case B — already-encrypted disk (keep your passphrase!)

If the disk is already GELI-encrypted with a passphrase, **do not overwrite key
slot 0** — that would destroy your passphrase recovery. Instead add the TPM2 key
as **slot 1** with `--keyno 1`:

```sh
# 1. Attach the existing encrypted provider with your passphrase.
sudo geli attach /dev/ada0p3                    # prompts for your passphrase
#    (or: sudo geli attach -j /path/to/passfile /dev/ada0p3)

# 2. Provision into key slot 1, leaving slot 0 (your passphrase) intact.
sudo python3 /path/to/patch/script/setup_gkut2.py --geom=ada0p3 --keyno 1
#    → "Success!"

# 3. Reboot and verify (dmesg | grep GKUT2 → "... we are done.").
```

Now the disk unlocks two ways:
- **TPM2** (slot 1) automatically on a trusted boot, and
- **your passphrase** (slot 0) manually, as recovery.

Verify recovery still works:

```sh
sudo geli detach ada0p3
sudo geli attach -n 0 /dev/ada0p3               # slot 0 = your passphrase
```

> `setup_gkut2.py` runs `tpm2_clear`, which wipes the TPM. If the TPM already
> holds keys you care about, back them up first. The GELI passphrase is untouched
> by `tpm2_clear` — it lives in the GELI metadata, not the TPM.

## Case B2 — add a FIDO2 security key (OR fallback or mandatory TPM2 + FIDO2)

You can combine FIDO2 with TPM2 in two modes:

- **Fallback (`OR`, default when `--fido2` is passed):** TPM2 unlocks unattended; if the PCR policy breaks (firmware/loader update), the loader falls back to FIDO2; if neither works, the recovery passphrase prompt follows.
- **Mandatory composite (`AND`, `--require-both`):** the 64-byte GELI key is XOR-split into a TPM2-sealed share and a FIDO2-wrapped share (`mode="and"` on the ESP). **Both** a matching TPM2 boot state **and** the FIDO2 token must release their shares; if either is missing or broken, the loader prints the composite recovery banner and falls straight through to the recovery passphrase slot.

```sh
# Build the provisioning helper (or install the `security/tpm2-secure-boot` package from the VaultBSD pkg repository with FIDO2 enabled):
cc -O2 -Wall -Wextra -Werror -o /usr/local/sbin/gkut2-fido2-provision \
    /path/to/patch/script/gkut2-fido2-provision.c \
    -I/usr/local/include -L/usr/local/lib -lfido2 -lcrypto

# Attach with your passphrase, then provision mandatory TPM2 + FIDO2 into slot 1:
sudo geli attach /dev/ada0p3
sudo python3 /path/to/patch/script/setup_gkut2.py \
    --geom=ada0p3 --keyno 1 --fido2 --require-both --save-tpm-auth /root/tpm.auth
#    → "Touch your security key ..." twice, then "Success!"
```

Useful FIDO2 options on `setup_gkut2.py`:

- `--fido2-scheme hmac-secret|largeblob` (default `hmac-secret`, works with non-resident credentials and optional `clientPin`; `largeblob` preserves CTAP2.1 `largeBlobKey` mode).
- `--fido2-pin <pin>`: supply the token's `clientPin` non-interactively during provisioning (if omitted and the token has a PIN, `gkut2-fido2-provision` prompts interactively; at boot, the loader prompts `FIDO2 PIN: `).
- `--fido2-device <dev>`: override auto-discovery (`fido_dev_info_manifest`).

Boot-time flow (all in the EFI loader; kernel verification remains factor-agnostic):

1. **Composite (`--require-both`):** TPM2 unseals its 64-byte share over an ECC P-256 salted/encrypted session -> FIDO2 prompts PIN (if configured) and `"FIDO2: touch your security key to unlock..."` -> loader XORs both shares -> `geli_add_key()`. Missing either factor falls straight to the recovery passphrase prompt.
2. **Fallback (`OR`):** TPM2 unlocks unattended; only if TPM2 fails does the loader try FIDO2 before falling back to recovery.

Details, blob format, crypto/CBOR hardening, and the QEMU test recipe: `docs/FIDO2-DESIGN.md`.

## Case C — encrypted root (automatic boot-time unlock)

For the root filesystem to unlock itself at boot, install FreeBSD with GELI
encryption (bsdinstall "Encrypt", or `INSTALLER-INTEGRATION.md`), install the
patched kernel + loader, then provision the root provider:

```sh
# Root is already attached at boot (you typed the passphrase once). Find it:
geli list                                       # e.g. Geom name: ada0p3.eli
sudo python3 /path/to/patch/script/setup_gkut2.py --geom=ada0p3 --keyno 1
sudo reboot
```

The loader releases the TPM2 (and, with `--fido2`, FIDO2) key and unlocks the
root GELI provider before the kernel mounts it — no passphrase prompt on a
trusted boot. Keep the passphrase (slot 0) for recovery.

> **Root partition notes:** FreeBSD's EFI `geliboot` only probes partitions
> carrying **both** the `BOOT` (`-b`) and `GELIBOOT` (`-g`) flags (`geli init -b -g`
> or `geli configure -g /dev/ada0p3`), and because `g_eli` attaches directly to
> `/dev/ada0p3`, use `/dev/ada0p3.eli` (rather than `/dev/gpt/...eli`) in
> `/etc/fstab` and `/boot/loader.conf`.

## Verify the TPM releases the key (independent check)

```sh
sudo tpm2_flushcontext -t -l                    # clear any leaked test sessions
cd /boot/efi/EFI/freebsd/gkut2
sudo tpm2_load -C 0x81000000 -u sym.pub -r sym.priv -c /tmp/sym.ctx
sudo tpm2_createpolicy --policy-pcr -l sha256:0,2,4,7,8 -L /tmp/pol.digest
sudo tpm2_startauthsession --policy-session -S /tmp/sess.ctx
sudo tpm2_policypcr -S /tmp/sess.ctx -l sha256:0,2,4,7,8 -L /tmp/pol.digest
sudo tpm2_encryptdecrypt -c /tmp/sym.ctx -d -t iv -o /tmp/gk.plain \
     -p session:/tmp/sess.ctx geli_key.enc
python3 -c "import hashlib;s=open('salt','rb').read();k=open('/tmp/gk.plain','rb').read();print('MATCH' if hashlib.sha256(s+k).digest()==open('/.gkut2_rootfs_marker','rb').read() else 'MISMATCH')"
sudo tpm2_flushcontext -t -l; sudo rm -f /tmp/gk.plain
```

`MATCH` confirms the TPM releases the correct key under the current boot state.

## Re-provisioning (after firmware / loader / Secure Boot changes)

The PCR policy is baked from the **current** boot measurements (plus an ECC
P-256 primary key for two-session salted/encrypted `TPM2_EncryptDecrypt2` response
decryption). If you change the loader, firmware, boot order, or Secure Boot
state, the policy no longer matches and the disk falls back to recovery (or
FIDO2 in `OR` mode). To re-bind without clearing the TPM, pass the owner auth
saved earlier via `--save-tpm-auth`:

```sh
sudo geli attach /dev/ada0p3                  # with your recovery passphrase
sudo python3 /path/to/patch/script/setup_gkut2.py \
    --geom=ada0p3 --keyno 1 --fido2 --require-both \
    --no-clear --owner-auth-file /root/tpm.auth
sudo reboot
```

Or if you did not save the TPM owner auth (default one-shot mode), clear the
TPM first (`sudo tpm2_clear`, or `lab/factory-reset.sh` in QEMU) and run
`setup_gkut2.py` cleanly.

## Recovery / safety

- **Always keep a passphrase key slot** (Case B/C use `--keyno 1`). A cleared
  TPM, changed firmware, or broken PCR policy otherwise locks you out.
- The loader falls back gracefully: if the TPM key cannot be released, it prints
  `GKUT2 - GELI Key from TPM2 was not used - OK.` and you can type the passphrase.
- Test on a spare disk or VM before touching a production root.