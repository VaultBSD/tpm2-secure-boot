# FIDO2 unlock factor — design (future work)

Status: **DESIGN ONLY**. No FIDO2 code exists yet. This document specifies how to
add a FIDO2 (CTAP2 `hmac-secret`) factor that unlocks the *same* GELI key as the
TPM2/GKUT2 factor, so the two coexist and the kernel half needs **zero changes**.

Read `docs/INSTALL.md` / `docs/TPM2-UNLOCK.md` and the patch sources
(`patch/stand/efi/loader/gkut2{flow,early,late,dec}.c`,
`patch/sys/kern/gkut2cpm.c`, `patch/script/setup_gkut2.py`) for the baseline
this extends.

## 1. Goal / non-goals

Goal: a user-present FIDO2 authenticator (USB HID, CTAP2, `hmac-secret`
extension) can release the GELI key at boot, as an alternative to the TPM2 PCR
policy. Useful when the PCR policy breaks (firmware/loader update) or when the
operator wants possession-based rather than machine-bound unlock.

Non-goals (this round): no loader USB stack, no CTAP2 implementation, no
provisioning code. Those are the future work items in §4–§5.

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

## 3. Key-wrap scheme

TPM2 factor (existing): `geli_key.enc = AES-128-CFB(symkey, IV, geli_key)`, where
`symkey` is a TPM2 storage key released only when the PCR policy matches.

FIDO2 factor (new):

```
shared = CTAP2 hmac-secret(credential, salt2)      # 32 B, authenticator-bound
key.enc = AES-256-CFB(shared, IV2, geli_key)       # same plaintext geli_key
key.mac = HMAC-SHA256(shared, IV2 ‖ key.enc)       # encrypt-then-MAC
```

- `salt2` is a fresh 32 B public value stored on the ESP (distinct from the GELI
  `salt`). `hmac-secret` is deterministic per `(credential, salt2)` and only the
  authenticator can compute it; the ESP blob is useless without the token.
- **Cipher choice:** reuse the loader's existing AES-CFB + SHA256/HMAC
  primitives (`g_eli_crypto_*`, already linked for GELI) rather than adding
  AES-GCM. CFB is unauthenticated, so the explicit encrypt-then-MAC `key.mac` is
  mandatory and must be checked *before* decrypting. This avoids new loader
  crypto. (If GCM is preferred later, it is a self-contained addition; the blob
  format below reserves an `alg` field for it.)
- The decrypted `geli_key` feeds the *same* `geli_add_key()` path as TPM2
  (`gkut2flow.c:96-99`), so root unlock and the marker check are unchanged.

## 4. ESP layout

The loader reads the **5-char** dir `/efi/freebsd/gkut2/` (the `GKOUT` macro).
A stray 6-char `gkout2/` dir already caused a provisioning-drift incident — do
not introduce lookalike names. Put the FIDO2 blob set in a subdirectory:

```
/efi/freebsd/gkut2/            # existing TPM2 blobs (unchanged)
    salt  iv  policy_pcr  primary_handle  sym.pub  sym.priv  geli_key.enc
/efi/freebsd/gkut2/fido2/      # new
    cred_id      # CTAP2 credential ID (binary)
    rp_id        # relying-party ID string (e.g. "freebsd-geli")
    salt2        # 32 B public hmac-secret salt
    iv2          # 16 B AES-CFB IV
    key.enc      # AES-256-CFB(shared, iv2, geli_key)
    key.mac      # HMAC-SHA256(shared, iv2 ‖ key.enc)
    alg          # "aes256cfb-hmac-sha256" (future: "aes256gcm")
```

`gkut2_efi_read_file()` opens full paths via SimpleFS, so a subdirectory works
without changing the 5-char constant.

## 5. Loader work items (the bulk of the future effort)

The EFI loader has **no USB stack** today. `EFI_USB_IO_PROTOCOL` is the firmware
interface for raw USB. New code, in rough dependency order:

1. **USB HID transport** over `EFI_USB_IO_PROTOCOL`: enumerate HID devices,
   interrupt IN/OUT reports, 64-byte report framing.
2. **CTAP2 CBOR**: `authenticatorGetInfo`, `authenticatorGetAssertion` with the
   `hmac-secret` extension (CTAP2.1 `hmac-secret-mc` if multiple credentials).
   Minimal CBOR encoder/decoder (the loader has no CBOR today).
3. **pinUvAuthProtocol2** if the credential has a PIN: ECDH + HKDF + AES-CBC
   pinUvAuth token. (Skip for PIN-less lab credentials; required for production.)
4. **User presence / touch**: poll for the touch assertion, with a timeout and a
   clear on-screen prompt; fall back gracefully if no token/touch.
5. **Factor selection** in `gkut2_early()`: try TPM2 first (unattended). On TPM2
   failure (e.g. PCR mismatch → `Tpm2Load`/`EncryptDecrypt2` error), if a FIDO2
   blob set exists, prompt for the token and run the FIDO2 release. Both feed
   `geli_add_key()`. Keep the existing wipe + 10 s pause + `efi_exit` fallback to
   manual passphrase on total failure.

Hook point: `gkut2_early()` (`gkut2flow.c:61`) after `gkut2_decrypt_key()` fails,
before `goto Error`. The FIDO2 path produces the same `state->geli_key` +
`state->salt`, so `gkut2_late()` and the kernel are untouched.

## 6. Provisioning flow (guest userspace)

Use ports `security/libfido2` (`fido2-cred`, `fido2-assert`) — no loader code
needed to *provision*:

1. Create a credential with the `hmac-secret` extension:
   `fido2-cred make -h -t cred_param` (rp_id, user, PIN/UV as configured).
2. `fido2-assert` with `salt2` → `shared` (32 B).
3. Wrap the **same `geli_key`** the TPM2 factor uses (§3) → write the `fido2/`
   blob set.
4. **Keep a recovery passphrase in GELI key slot 1** (`geli setkey -n 1 -J
   passfile`) so a lost token *and* a broken TPM is still recoverable. Slot 0 is
   the TPM/FIDO2 key; slot 1 is the human recovery secret.

Extend `setup_gkut2.py` with a `--fido2` mode (or a sibling script) that reuses
the already-generated `geli_key`/`salt` rather than generating new ones.

## 7. Threat model comparison

| Property | TPM2 (GKUT2) | FIDO2 (hmac-secret) |
|---|---|---|
| Binding | machine + boot state (PCR 0,2,4,7,8) | possession of token (+PIN +touch) |
| Unattended boot | yes | no (touch required) |
| Firmware/loader update | breaks PCR policy → re-bake | unaffected |
| Offline attack on ESP blob | infeasible without TPM | infeasible without token (32 B secret) |
| Stolen disk + ESP | safe (TPM-bound) | safe (token-bound) |
| Stolen token | n/a | risk if PIN-less; PIN + UV mitigates |
| Lost factor | re-provision (factory reset) | use TPM2 factor or slot-1 passphrase |

Revocation (either factor compromised): generate a new `geli_key`, re-wrap for
**both** factors, `geli setkey -n 0`, rewrite the marker. The shared-key design
means one rotation covers both.

## 8. Open questions

- PIN-less lab credential vs production PIN/UV: which to ship first?
- Multiple FIDO2 tokens (backup token) — CTAP2.1 `hmac-secret-mc` or one
  credential per token with separate blob sets?
- Should FIDO2 be tried *before* TPM2 when a token is inserted (user intent), or
  always TPM2-first? Current proposal: TPM2-first, FIDO2 on failure.
- USB HID in the loader: reuse any existing `stand` USB code, or write minimal
  `EFI_USB_IO_PROTOCOL` HID from scratch? (Survey `stand/efi` first.)

## 9. Sequencing

This factor is independent of the TPM2 Secure Boot work and can be built after
it. The shared-key + factor-agnostic-kernel design means adding FIDO2 later does
not disturb the proven TPM2 path. Do the TPM2 gates first (auto-unlock + Secure
Boot enforcement + GELI root), then implement §5–§6.

## 10. Testing — no physical key required

You do **not** need a physical FIDO2 key to develop/test this in a VM. QEMU
(mainline, incl. QEMU 11) emulates a FIDO2 authenticator with the **HMAC-secret**
extension via the `canokey` device — the exact extension §3 uses.

- **Emulated key (recommended for development):** build
  [`canokey-qemu`](https://github.com/canokeys/canokey-qemu) (`libcanokey-qemu`)
  and QEMU with `--enable-canokey`, then:

  ```sh
  qemu-system-x86_64 -usb -device canokey,file=$HOME/.canokey-file ...
  ```

  The guest sees a real USB FIDO2 device (`20a0:42d4` CanoKey). It supports
  Ed25519 + HMAC-secret, discoverable credentials, PIN/UV. Debugging aids:
  `-DQEMU_DEBUG_OUTPUT=ON` (inside-the-key trace), `--trace "canokey_*"`, and
  `pcap=key.pcap` (capture guest↔key USB packets) — ideal for bringing up the
  loader's CTAP2/HID stack (§5). Limitation: one CanoKey per QEMU instance.
  Docs: <https://www.qemu.org/docs/master/system/devices/canokey.html>.
  (QEMU's `usb-u2f` device is CTAP1/U2F only — no HMAC-secret — so use `canokey`.)

- **Physical key + USB passthrough (most realistic):** pass a real key through
  with `-device usb-host,vendorid=…,productid=…` (or `hostbus`/`hostaddr`).
  Exercises real touch/PIN behavior.

- **Crypto-only, no USB at all:** the `hmac-secret` derivation and key
  wrap/unwrap (§3) can be tested in userspace with a software authenticator
  (e.g. `python-fido2`), since `hmac-secret` is deterministic per
  `(credential, salt2)`. This validates provisioning + the wrap scheme without
  any USB or boot — but does **not** exercise the loader's USB/CTAP2 stack.

> Note: the distro QEMU may not be built with `--enable-canokey`; you may need to
> build QEMU (or use the `canokeys/qemu` fork) with `libcanokey-qemu`. And recall
> there is **no FIDO2 loader code yet** — this section describes how to test once
> §5–§6 are implemented.