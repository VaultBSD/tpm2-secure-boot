# FIDO2 and composite TPM2+FIDO2 unlock — design and implementation

Status: **IMPLEMENTED and verified in QEMU** (FreeBSD 15.1, OVMF, virtual TPM2,
and emulated CanoKey across `hmac-secret`, `clientPin`, `largeblob`, `OR` fallback,
and mandatory `AND` composite modes on both scratch GELI volumes and a full
GELI-encrypted rootfs). Because both modes produce `geli_key` + `salt` inside the
loader before calling `geli_add_key()`, the kernel half needs **zero changes**
to its factor logic.

Read `docs/INSTALL.md` / `docs/TPM2-UNLOCK.md` and the patch sources
(`patch/stand/efi/loader/gkut2{flow,crypto,hid,cbor,fido2,early,dec,late,util}.c`,
`patch/sys/kern/gkut2cpm.c`, `patch/script/setup_gkut2.py`,
`patch/script/gkut2-fido2-provision.c`) for the full picture.

## 1. Goal and composition modes

The EFI loader supports two ways of combining TPM2 (`GKUT2`) and a USB HID
CTAP2 FIDO2 authenticator (`mode` file on the ESP):

- **Mandatory composite (`mode = "and"`, `setup_gkut2.py --fido2 --require-both`):**
  the 64-byte GELI User Key `K` is split at provisioning time as
  `K = tpm_share XOR fido_share`. `tpm_share` is sealed to the TPM2 PCR policy
  and `fido_share` is wrapped under the FIDO2 token. At boot, **both** TPM2
  and FIDO2 must succeed to reconstruct `K`. If either factor fails or is absent,
  zero shares leak `K` and the loader prints the composite recovery banner
  (`"This disk needs BOTH a matching TPM2 boot state AND your FIDO2 security key; one of them is missing."`)
  before falling through to the GELI recovery passphrase slot.
- **Fallback (`mode = "or"`, or missing `mode` file):** TPM2 unlocks
  unattended when PCRs match (e.g. normal boots); if TPM2 fails (firmware or
  loader update), FIDO2 releases the full `K`; if neither works, the standard
  recovery passphrase prompt follows.

In both modes, interactive `clientPin` (`pinUvAuthProtocol2` and `1`) is
supported via the loader's `FIDO2 PIN: ` prompt (`pwgets()`) and multiple HID
devices (up to 8) are probed in sequence.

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

## 3. FIDO2 secret schemes: `hmac-secret` (default) vs `largeBlobKey`

`gkut2crypto.c` brings NIST P-256 ECDH (`gkut2_p256_keygen` / `gkut2_p256_ecdh`
via FreeBSD's base BearSSL `ec_p256_m31.c` + `ccopy.c`), HMAC-SHA256,
HKDF-SHA256, and SP 800-108 KDFa / SP 800-56A KDFe directly into the EFI loader:

- **`hmac-secret` (default, `scheme = "hmac-secret"`):** creates a **non-resident**
  credential (`rk = false`, conserving authenticator resident slots and working
  across virtually all CTAP2 tokens). During `getAssertion`, the loader performs
  P-256 `authenticatorClientPIN` `getKeyAgreement`, optional interactive
  `getPinUvAuthTokenUsingPinWithPermissions` / `getPinToken` (`pinUvAuthProtocol2`
  with protocol `1` fallback), and passes a 32-byte `salt2` encrypted with
  `aes_key` and authenticated with `hmac_key`. The authenticator returns the
  32-byte `hmac-secret` output in `authData` extensions.
- **`largeBlobKey` compatibility (`-s largeblob`, `scheme = "largeblob"`):**
  creates a **resident** credential (`rk = true`) with CTAP2.1 `largeBlobKey`,
  preserved for tokens or existing deployments provisioned without `hmac-secret`.

## 4. Key-wrap scheme

TPM2 factor: `geli_key.enc = AES-128-CFB(symkey, IV, secret)`, where `symkey` is
a TPM2 symmetric key bound to the PCR policy (`sha256:0,2,4,7,8`), sealed under
an **ECC P-256 primary key** (`-G ecc256`). At boot, `gkut2_decrypt_key()` uses a
two-session `TPM2_EncryptDecrypt2` call — Session 1 (`TPM_SE_POLICY` PolicyPCR)
authorizes `symkey`, while Session 2 (`TPM_SE_HMAC`, salted via P-256 ECDH on
the primary key with `Bind = TPM_RH_NULL`) encrypts the plaintext response
parameter over the TPM bus with AES-128-CFB without exposing `object.authValue`.
All transient handles and auth sessions are flushed on every exit path via
`Tpm2FlushContext()`.

FIDO2 factor (`hkdf-v1`, written to `fido2/kdf`):

```
k_enc   = HMAC-SHA256(shared, "gkut2-fido2-enc-v1")   # 32 B domain-separated enc key
k_mac   = HMAC-SHA256(shared, "gkut2-fido2-mac-v1")   # 32 B domain-separated MAC key
key.enc = AES-256-CBC(k_enc, iv2, secret)             # raw CBC, no padding (64 B)
key.mac = HMAC-SHA256(k_mac, iv2 ‖ key.enc)           # constant-time verified before decrypt
```

Legacy blobs without a `kdf` file remain readable (`k_enc = k_mac = shared`).
When `mode = "and"`, `secret` is `tpm_share` for TPM2 and `fido_share` for FIDO2
(`K = tpm_share XOR fido_share`); when `mode = "or"`, `secret = K`. All secrets,
intermediate keys, and shares are wiped with `explicit_bzero()`.

## 5. ESP layout

The loader reads the **5-char** dir `/efi/freebsd/gkut2/` (the `GKOUT` macro).
A stray 6-char `gkout2/` dir already caused a provisioning-drift incident — do
not introduce lookalike names. The FIDO2 blob set lives in a subdirectory:

```
/efi/freebsd/gkut2/            # TPM2 + policy blobs
    salt  iv  policy_pcr  primary_handle  sym.pub  sym.priv  geli_key.enc  mode
/efi/freebsd/gkut2/fido2/
    cred_id      # CTAP2 credential ID (binary)
    rp_id        # relying-party ID string ("vaultbsd.local")
    iv2          # 16 B AES-CBC IV
    key.enc      # AES-256-CBC(k_enc, iv2, secret), 64 B
    key.mac      # HMAC-SHA256(k_mac, iv2 ‖ key.enc), 32 B
    scheme       # "hmac-secret" or "largeblob"
    kdf          # "hkdf-v1"
    salt2        # 32 B random salt (present when scheme == "hmac-secret")
```

`gkut2_efi_read_file()` opens full paths via SimpleFS, so a subdirectory works
without changing the 5-char constant.

## 6. Loader implementation

| File | Role |
|---|---|
| `stand/efi/include/Protocol/UsbIo.h` | Minimal `EFI_USB_IO_PROTOCOL` (the loader ships the GUID but not the struct). Function order must match EDK2 exactly. |
| `stand/efi/loader/gkut2crypto.c` | Constant-time compare (`gkut2_ct_memcmp`), HMAC-SHA256, HKDF, TPM2 KDFa/KDFe, P-256 ECDH/keygen via BearSSL (`ec_p256_m31.c`), AES-128-CFB. |
| `stand/efi/loader/gkut2hid.c` | Find all FIDO HID interfaces (`gkut2_hid_find_all`, up to 8) via HID report descriptor item walking (`0xF1D0`), CTAPHID INIT + 64-byte report framing, `getsecs()` deadline, keepalive (`0xBB`) handling. |
| `stand/efi/loader/gkut2cbor.c` | Bounds-checked CTAP2 CBOR encoder (`CBOR_ENC` overflow flag) and integer-overflow-safe decoder (`CBOR_MAX_DEPTH = 16`). |
| `stand/efi/loader/gkut2fido2.c` | `getInfo`, P-256 `keyAgreement`, `pinUvAuthProtocol2`/`1` PIN prompt (`pwgets()`), `getAssertion` (`hmac-secret` / `largeBlobKey`), CT MAC check, AES-CBC unwrap. |
| `stand/efi/loader/gkut2flow.c` | Reads `/efi/freebsd/gkut2/mode` (`"and"` XOR-split composite vs `"or"` fallback) and dispatches `geli_add_key()` or `gkut2_recovery_banner()`. |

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
cc -O2 -Wall -Wextra -Werror -o gkut2-fido2-provision gkut2-fido2-provision.c \
    -I/usr/local/include -L/usr/local/lib -lfido2 -lcrypto
sudo ./gkut2-fido2-provision -k geli_key.bin [-d /dev/uhid0] \
    [-g /boot/efi/efi/freebsd/gkut2] [-s hmac-secret|largeblob] [-p pin]
```

By default `-d` auto-discovers the first FIDO2 HID device via
`fido_dev_info_manifest()`, `-s` defaults to `hmac-secret` (non-resident), and
if the token has `clientPin` enabled and `-p` is omitted, it prompts via
`termios` (`ECHO` disabled). It wraps the 64-byte key/share using `hkdf-v1` and
wipes stack secrets with `OPENSSL_cleanse()`.

`setup_gkut2.py --fido2` stages all ESP artifacts in a temporary directory and
runs `gkut2-fido2-provision` **before** `tpm2_clear` or `geli setkey`, so a
token error leaves TPM and GELI state untouched:

```sh
# Mandatory TPM2 AND FIDO2 (XOR-split key shares):
sudo python3 setup_gkut2.py --geom <provider> --keyno 1 --fido2 --require-both

# Fallback TPM2 OR FIDO2:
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

| Property | TPM2 (`OR`) | FIDO2 `hmac-secret` | Mandatory `TPM2 + FIDO2` (`AND`) |
|---|---|---|---|
| Binding | machine + PCR `0,2,4,7,8` | token + touch (+ PIN if set) | **both** PCR state **and** token (+ PIN) |
| Unattended boot | yes | no (touch / optional PIN) | no (touch / optional PIN) |
| Offline attack on ESP blob | infeasible without TPM | infeasible without token | requires breaking both TPM and token |
| Stolen machine + stolen token | n/a | vulnerable if PIN-less | PIN protects FIDO share; tampered boot breaks TPM share |
| Missing/broken factor | falls back to FIDO2 or recovery | recovery passphrase | falls straight to recovery passphrase (`UsedKey: 0`) |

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

| Scenario | Condition | Loader output | Kernel result |
|---|---|---|---|
| **Composite `AND` (`hmac-secret`, ECC P-256 TPM2)** | Both TPM2 and CanoKey present | `FIDO2: key released`, marker matched (no non-ECC warning) | `vtbd1.eli` ACTIVE, `UsedKey: 1`, `kenv` sanitized |
| **Composite `AND` (missing TPM2)** | `geli_key.enc` hidden | composite recovery banner + `Enter passphrase for vtbd1:` | recovery passphrase → `UsedKey: 0` |
| **Composite `AND` (missing FIDO2)** | `fido2/` hidden | composite recovery banner + `Enter passphrase for vtbd1:` | recovery passphrase → `UsedKey: 0` |
| **Composite `AND` + `clientPin`** | `clientPin=1234` (`pinUvAuthProtocol2`) | `FIDO2 PIN: ****` → `FIDO2: key released`, marker matched | `vtbd1.eli` ACTIVE, `UsedKey: 1` |
| **`OR` mode (`largeblob`)** | TPM2 present → `geli_key.enc` hidden | TPM2 unattended; then FIDO2 `largeBlobKey` `FIDO2: key released` | `UsedKey: 1` in both boots |
| **Encrypted root (`sbe-geliroot`, `AND`)** | `vtbd0p2` with `geli -b -g`, both present | `FIDO2: key released`, marker matched | mounts `ufs:/dev/vtbd0p2.eli`, `UsedKey: 1` |
| **Encrypted root (`sbe-geliroot`, no FIDO2)** | `canokey` removed | `FIDO2: no security key found`, composite banner, `Enter passphrase for disk0p2::` | recovery passphrase → mounts root, `UsedKey: 0` |