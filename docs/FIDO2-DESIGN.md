# FIDO2 unlock factor — design and implementation

Status: **IMPLEMENTED and verified in QEMU** (FreeBSD 15.1, OVMF, emulated
CanoKey). The loader releases the *same* GELI key as the TPM2/GKUT2 factor, so
the kernel half needs **zero changes**.

Read `docs/INSTALL.md` / `docs/TPM2-UNLOCK.md` and the patch sources
(`patch/stand/efi/loader/gkut2{flow,hid,cbor,fido2}.c`,
`patch/sys/kern/gkut2cpm.c`, `patch/script/setup_gkut2.py`,
`patch/script/gkut2-fido2-provision.c`) for the full picture.

## 1. Goal / non-goals

Goal: a user-present FIDO2 authenticator (USB HID, CTAP2) can release the GELI
key at boot, as an alternative to the TPM2 PCR policy. Useful when the PCR
policy breaks (firmware/loader update) or when the operator wants
possession-based rather than machine-bound unlock. If neither factor works, the
loader prints a friendly banner and the normal GELI recovery passphrase prompt
follows.

Non-goals: no PIN/UV entry in the loader, no backup-token management UI, no
kernel changes.

## 2. Why the kernel needs no changes

The kernel half is **factor-agnostic**. It only ever sees:

- `marker = SHA256(salt ‖ geli_key)` in `/.gkut2_rootfs_marker`, and
- kenv `kern.geom.eli.kut2.nonce` (64 B random) +
  `digest = SHA256(marker ‖ nonce)`.

`gkut2_sanitize_kenv` (SI_SUB_KMEM) validates and wipes the kenvs;
`gkut2_check_rootfs_marker` (mountroot, PRI_FIRST) re-checks
`SHA256(marker_file ‖ nonce) == digest`. Any factor that releases the **same
`geli_key` and `salt`** produces the same marker and the same nonce chain, so the
kernel cannot tell TPM2 from FIDO2. **Keep `salt` and `geli_key` shared across
factors.** Only the loader's key-release step differs.

The released key reaches the kernel through the standard GELI key buffer
(`geli_add_key()` → `geli_export_key_metadata()` → `MODINFOMD_KEYBUF`), exactly
as for TPM2. `g_eli_taste()` tries every key-buffer entry against every slot.

## 3. Why `largeBlobKey`, not `hmac-secret`

The original design used CTAP2 `hmac-secret`. That extension's *getAssertion*
input requires a P-256 ECDH key agreement (`keyAgreement` + `saltEnc` +
`saltAuth`), and the EFI loader has no ECDH/P-256 code — adding it would mean a
new crypto primitive in the boot path.

CTAP2 `largeBlobKey` returns a **32-byte deterministic per-credential secret**
with no ECDH, no PIN/UV and no salt exchange: the request is just
`extensions: {"largeBlobKey": true}` and the response carries the key as a
32-byte string. CanoKey (and other CTAP2.1 keys) advertise it in `getInfo`.
Security is equivalent to a PIN-less `hmac-secret` credential: possession of the
token plus user presence.

## 4. Key-wrap scheme

TPM2 factor (existing): `geli_key.enc = AES-128-CFB(symkey, IV, geli_key)`, where
`symkey` is a TPM2 storage key released only when the PCR policy matches.

FIDO2 factor:

```
wrap    = CTAP2 largeBlobKey(credential)          # 32 B, authenticator-bound
key.enc = AES-256-CBC(wrap, iv2, geli_key)        # raw CBC, no padding (64 B)
key.mac = HMAC-SHA256(wrap, iv2 ‖ key.enc)        # encrypt-then-MAC
```

- The credential is **resident** (`rk: true`) with the `largeBlobKey` extension;
  the authenticator stores the flag and returns the same 32-byte secret on every
  `getAssertion` for that credential.
- **Cipher choice:** the loader already has AES-CBC (`geliboot_crypt`,
  `CRYPTO_AES_CBC`) and SHA256/HMAC for GELI. No new crypto. CBC is
  unauthenticated, so `key.mac` is mandatory and is checked *before* decrypting.
  Padding is disabled on both sides: the plaintext is exactly 64 bytes.
- The decrypted `geli_key` feeds the *same* `geli_add_key()` path as TPM2, so
  root unlock and the marker check are unchanged.

## 5. ESP layout

The loader reads the **5-char** dir `/efi/freebsd/gkut2/` (the `GKOUT` macro).
A stray 6-char `gkout2/` dir already caused a provisioning-drift incident — do
not introduce lookalike names. The FIDO2 blob set lives in a subdirectory:

```
/efi/freebsd/gkut2/            # existing TPM2 blobs (unchanged)
    salt  iv  policy_pcr  primary_handle  sym.pub  sym.priv  geli_key.enc
/efi/freebsd/gkut2/fido2/
    cred_id      # CTAP2 credential ID (binary)
    rp_id        # relying-party ID string ("vaultbsd.local")
    iv2          # 16 B AES-CBC IV
    key.enc      # AES-256-CBC(wrap, iv2, geli_key), 64 B
    key.mac      # HMAC-SHA256(wrap, iv2 ‖ key.enc), 32 B
```

`gkut2_efi_read_file()` opens full paths via SimpleFS, so a subdirectory works
without changing the 5-char constant.

## 6. Loader implementation

| File | Role |
|---|---|
| `stand/efi/include/Protocol/UsbIo.h` | Minimal `EFI_USB_IO_PROTOCOL` (the loader ships the GUID but not the struct). Function order must match EDK2 exactly. |
| `stand/efi/loader/gkut2hid.c` | Find the FIDO HID interface (report-descriptor usage page `0xF1D0`), CTAPHID INIT + 64-byte report framing, keepalive (`0xBB`) handling. |
| `stand/efi/loader/gkut2cbor.c` | Minimal CBOR encoder/decoder for the CTAP2 messages. |
| `stand/efi/loader/gkut2fido2.c` | `getAssertion` with `largeBlobKey`, MAC check, AES-CBC unwrap, read the shared `salt`. |
| `stand/efi/loader/gkut2flow.c` | Factor order: TPM2 → FIDO2 → recovery banner. |

Factor selection in `gkut2_early()`: try TPM2 first (unattended). If it does not
release a key, try FIDO2. Both feed `geli_add_key()`. If neither works, the
loader prints a short explanation and returns success so the normal GELI
passphrase prompt (the recovery secret) is shown.

USB notes that cost real debugging time:

- OVMF reports a short control transfer (report descriptor smaller than the
  requested buffer) as `EFI_DEVICE_ERROR`; the bytes are still valid, so the
  descriptor scan must not treat that as fatal.
- **OVMF's UHCI driver cannot send interrupt OUT transfers** (it hardcodes
  `EfiUsbDataIn` in `Uhci2SyncInterruptTransfer`). The key must be attached to
  `qemu-xhci` (or a real xHCI/EHCI controller), never to `-usb`/UHCI.

## 7. Provisioning (guest userspace)

`patch/script/gkut2-fido2-provision.c` uses `security/libfido2` + base
`libcrypto`:

```sh
cc -O2 -Wall -o gkut2-fido2-provision gkut2-fido2-provision.c \
    -I/usr/local/include -L/usr/local/lib -lfido2 -lcrypto
sudo ./gkut2-fido2-provision -k geli_key.bin [-d /dev/uhid0] \
    [-g /boot/efi/efi/freebsd/gkut2]
```

It creates the resident credential, reads the `largeBlobKey`, wraps the key and
writes the blob set. The key file must be **exactly 64 bytes**.

`setup_gkut2.py --fido2` runs it automatically with the same plaintext key the
TPM2 factor wraps, before the key file is wiped:

```sh
sudo python3 setup_gkut2.py --geom <provider> --keyno 1 --fido2
```

GELI slots: the raw (TPM/FIDO2) key goes into the slot(s) given by `--keyno`;
keep a human recovery passphrase in the other slot. With `--keyno 1`, slot 0 is
the recovery passphrase and slot 1 is the shared raw key.

> **Bug fixed here:** upstream wiped the key file with `open(..., 'ab')` *before*
> `geli setkey`. Append mode ignores `seek(0)`, so the file grew to 128 bytes —
> and `geli` hashes the **whole** key file, so the installed User Key could never
> match the loader's `HMAC(geli_key)`. The wipe now happens after `setkey` and
> truncates.

## 8. Threat model comparison

| Property | TPM2 (GKUT2) | FIDO2 (largeBlobKey) |
|---|---|---|
| Binding | machine + boot state (PCR 0,2,4,7,8) | possession of token + touch |
| Unattended boot | yes | no (touch required) |
| Firmware/loader update | breaks PCR policy → re-bake | unaffected |
| Offline attack on ESP blob | infeasible without TPM | infeasible without token |
| Stolen disk + ESP | safe (TPM-bound) | safe (token-bound) |
| Stolen token | n/a | risk: PIN-less, touch only |
| Lost factor | re-provision (factory reset) | use TPM2 or the recovery passphrase |

Revocation (either factor compromised): generate a new `geli_key`, re-wrap for
**both** factors, `geli setkey`, rewrite the marker. The shared-key design means
one rotation covers both.

## 9. Testing — no physical key required

QEMU emulates a FIDO2 authenticator with the `canokey` device
(`libcanokey-qemu`). `lab/build-qemu.sh` builds QEMU + the library in one
command and applies one necessary emulator fix:

> **canokey-qemu bug:** `USBD_ConfigurationDescriptor()` reported a length that
> always included the optional (disabled) keyboard interface — 32 bytes more
> than the descriptor it returned. OVMF trusts that length, rejects the
> descriptor and never configures the HID endpoints, so the key answers on EP0
> but has no usable interrupt pipes. The build script patches it to report the
> real `wTotalLength`.

Run the lab with the key on xHCI:

```sh
SBE_FIDO2_KEY=1 SBE_SCRATCH_DISK=1 lab/run-secure-boot.sh sbe-test
# or manually:
qemu-system-x86_64 -device qemu-xhci,id=xhci \
    -device canokey,bus=xhci.0,file=$HOME/.canokey-file ...
```

Do **not** pre-create the key file: an empty file makes littlefs report a
corrupted dir pair. QEMU/canokey fabricate it on first use. The build uses
`ENABLE_DUMB_DONGLE`, so user presence is auto-satisfied (no touch needed).

For a full GELI end-to-end test on a scratch disk (not an encrypted root):

```sh
sudo geli init -b -s 4096 -l 256 -J recovery.pass /dev/vtbd1   # -b = BOOT flag
sudo geli attach -j recovery.pass /dev/vtbd1
sudo python3 setup_gkut2.py --geom vtbd1 --keyno 1 --fido2
echo 'geom_eli_load="YES"' >> /boot/loader.conf
```

The **BOOT flag** (`geli init -b` / `geli configure -b`) is required:
`g_eli_taste()` refuses to auto-attach providers without it. `geom_eli_load`
makes sure the class is present before the disk is tasted.

Physical keys work too: pass one through with
`-device usb-host,vendorid=…,productid=…` and use the same provisioning helper.

## 10. Verified evidence (QEMU, FreeBSD 15.1)

Same provisioning, same GELI scratch volume, three consecutive boots:

| Boot | Condition | Loader output | Kernel result |
|---|---|---|---|
| 1 | TPM2 blobs present | marker matched, no FIDO2 prompt | `vtbd1.eli` ACTIVE, `UsedKey: 1` |
| 2 | `geli_key.enc` hidden | `FIDO2: key released` | `vtbd1.eli` ACTIVE, `UsedKey: 1` |
| 3 | TPM2 **and** FIDO2 blobs hidden | recovery banner + `Enter passphrase for vtbd1:` | recovery passphrase → `UsedKey: 0` |

Restoring the TPM2 blob returned boot 1 behaviour. No passphrase was typed in
boots 1 and 2.