# Tutorial: FreeBSD with a disk that unlocks itself

**For someone who has never installed FreeBSD.** By the end you will have:

- FreeBSD installed on a **fully encrypted disk** (GELI),
- the disk unlocking **automatically** at power-on using your computer's **TPM2 chip**,
- a **FIDO2 security key** (a USB key like a YubiKey or CanoKey) as a backup way to unlock,
- and your **passphrase** as the last-resort recovery way.

If any one of those three works, the machine boots. You only type a passphrase
when the other two are unavailable.

Time needed: about 1–2 hours, most of it waiting for a build. You need:

| Thing | Notes |
|---|---|
| A computer with a **TPM 2.0** chip | Most machines from ~2016 on have one. Enable it in firmware setup if missing. |
| UEFI firmware (not legacy BIOS) | The loader patch is UEFI-only. |
| A FreeBSD 15.1 install USB/DVD | <https://download.freebsd.org/releases/amd64/amd64/ISO-IMAGES/15.1/> |
| A FIDO2 security key *(optional)* | Without it you still get TPM2 + passphrase. |
| A USB stick or second disk for backups | You will back up the stock loader/kernel before replacing them. |
| **A pen and paper** | For the recovery passphrase. Seriously. |

> **Try it in a virtual machine first.** The whole tutorial can be rehearsed in
> QEMU with a virtual TPM and a virtual FIDO2 key — no hardware needed.
> See [`LAB.md`](LAB.md). Everything below was exercised that way.

---

## 0. How it works (two pictures, no maths)

![Three ways to unlock the same disk](images/11-unlock-flow.png)

The encrypted disk has one secret key. Three different things can hand that key
to the loader at boot:

1. **TPM2 chip** — releases it only if the boot looks exactly like it did when
   you set things up. Silent, automatic, nothing to plug in.
2. **FIDO2 key** — releases it when you touch the key. Works even after a
   firmware or loader update (which breaks the TPM's "looks exactly like" check).
3. **Your passphrase** — the one you choose during install. Always works.

![Where everything lives on the disk](images/12-disk-layout.png)

Two important consequences:

- The files on the small EFI partition are **wrapped** (locked) copies of the
  key. Stealing the disk or those files gets an attacker nothing.
- **The passphrase is your safety net.** If you lose it *and* the TPM policy
  breaks *and* you lose the FIDO2 key, the data is gone. Write it down.

---

## 1. Install FreeBSD with an encrypted disk

Boot the install media in **UEFI mode**. You will see a blue text installer.
Use the arrow keys, `Tab`, `Space` and `Enter`; the mouse does nothing.

### 1.1 Welcome

![Installer welcome screen](images/01-installer-welcome.png)

Choose **Install** and press `Enter`.

### 1.2 Keyboard map

![Keymap selection](images/02-installer-keymap.png)

Leave **Continue with default keymap** unless you need another layout.
`Enter`.

### 1.3 Hostname

![Set hostname dialog](images/03-installer-hostname.png)

Type a name for the machine, e.g. `vaultbsd`. `Enter`.

### 1.4 What kind of install

![Select installation type](images/04-installer-type.png)

FreeBSD 15.1 media ships the system as **packages**, so choose
**Packages (Tech Preview)** (it is already highlighted). On older media the
equivalent choice is *Distribution Sets*.

![Network or offline installation](images/05-installer-offline.png)

Choose **Offline (Limited Packages)** to install from the media itself — no
network needed. (Network also works if you prefer the full package set.)

### 1.5 Partitioning: choose Auto (ZFS)

![Partitioning menu](images/06-installer-partitioning.png)

Choose **Auto (ZFS) — Guided Root-on-ZFS**. This is the guided path that offers
disk encryption. `Enter`.

### 1.6 Pick the disk

![ZFS configuration menu](images/07-zfs-menu.png)

You get a menu of options. First open **Pool Type/Disks**, keep **stripe**
(single disk), then tick your disk with `Space`:

![Select one or more disks](images/08-zfs-disks.png)

`Enter` to confirm. You are back at the options menu.

### 1.7 Turn encryption ON

Move down to **Encrypt Disks?** and press `Enter` so it reads **YES**:

![ZFS menu with Encrypt Disks? YES](images/09-zfs-encrypt.png)

> This is the single most important click in the whole install. If it says
> `NO`, your disk will **not** be encrypted.

Now move up to **>> Install** and press `Enter`. The installer asks for a
**passphrase** and then asks you to repeat it. This passphrase:

- unlocks the disk at boot until you finish this tutorial,
- stays forever as your **recovery** way in (key slot 0),
- is **not** stored anywhere on the disk.

Choose a long one (a sentence of 4–6 random words is good). **Write it down
now**, before you continue.

### 1.8 Confirm and install

![Last chance warning](images/10-zfs-lastchance.png)

The installer warns that it will destroy the disk's contents. Choose **YES**.
It partitions, encrypts, and installs. When it finishes, set the **root
password**, configure network/timezone as prompted, and reboot into your new
system. Remove the install media.

Log in as `root` with the password you just set.

**Check the encryption is real:**

```sh
geli list
```

You should see a provider ending in `.eli` (for example `ada0p3.eli` or
`vtbd0p3.eli`) with `EncryptionAlgorithm: AES-XTS`. Note its name **without**
the `.eli` — you will need it below (we will call it `ada0p3`).

---

## 2. Get the source and the patch

The unlock feature is a small patch to the FreeBSD loader and kernel. You build
it from source once.

```sh
# tools we need
pkg install -y git python3 tpm2-tools libfido2

# the FreeBSD 15.1 source (about 1 GB, takes a while)
git clone --branch releng/15.1 --depth 1 https://git.FreeBSD.org/src.git /usr/src

# this project
git clone https://github.com/VaultBSD/tpm2-secure-boot.git /root/tpm2-secure-boot
cd /root/tpm2-secure-boot/patch
python3 apply_patch.py --target-dir=/usr/src
```

`apply_patch.py` prints what it changed and refuses to run twice. If it says
"already applied", you are fine.

> **Virtual machine?** OVMF (the QEMU firmware) lacks a memory-overwrite
> variable the loader checks. Add this to `/etc/src.conf` before building:
> `LOADER_GKUT2_IGNORE_MORC_ERROR=yes`. Real firmware does not need it.

---

## 3. Build and install the patched loader + kernel

This is the long part (roughly 40–60 minutes on 4 cores). Everything is logged.

```sh
cd /usr/src
make -j4 buildworld            # one-time prerequisite for the loader
make -j4 buildkernel KERNCONF=GENERIC
cd stand/efi/loader && make    # produces loader_lua.efi
```

Install, **keeping backups** so you can undo:

```sh
cd /usr/src
make installkernel KERNCONF=GENERIC INSTKERNNAME=gkut2

# back up the stock pieces first
cp /boot/kernel/kernel /boot/kernel/kernel.orig
cp /boot/loader.efi /boot/loader.efi.bak
cp /boot/efi/EFI/BOOT/bootx64.efi /boot/efi/EFI/BOOT/bootx64.efi.bak

# swap in the patched kernel and install the patched loader (both copies)
install -m 0755 /boot/gkut2/kernel /boot/kernel/kernel
L=/usr/obj/usr/src/amd64.amd64/stand/efi/loader/loader_lua.efi
install -m 0755 "$L" /boot/loader.efi
install -m 0755 "$L" /boot/efi/EFI/BOOT/bootx64.efi
reboot
```

> **PkgBase note:** if `installkernel` complains that the kernel came from
> packages, the `INSTKERNNAME=gkut2` slot above is the workaround — it installs
> to `/boot/gkut2/` without touching the package database, and you then replace
> only the bare `kernel` file.

After reboot, confirm the patched system is running:

```sh
dmesg | grep GKUT2
# expect: "GKUT2 - GELI Key from TPM2 was not used - OK."
```

That message is *good*: it means the new kernel and loader are alive and simply
have no key provisioned yet. Your passphrase still unlocks the disk as usual.

> **Do not provision yet if you plan more firmware/loader changes.** The TPM
> binds to the exact boot state; provision only once the loader you will keep
> is installed (see §7).

---

## 4. Provision the TPM2 factor

This generates a fresh random disk key, locks a copy of it inside the TPM2
chip's policy, and adds it to GELI as **key slot 1** — leaving your passphrase
in slot 0 untouched.

```sh
cd /root/tpm2-secure-boot/patch/script
python3 setup_gkut2.py --geom ada0p3 --keyno 1
```

(Replace `ada0p3` with the provider name you noted in §1.8.)

You will see it clear and take ownership of the TPM, write seven small files to
`/boot/efi/efi/freebsd/gkut2/`, and finish with `Success!`.

> **Warning:** `setup_gkut2.py` runs `tpm2_clear`. It wipes anything else stored
> in that TPM. On a lab machine that is fine; on a machine whose TPM holds other
> secrets, back them up first. The script is one-shot per TPM: to re-provision
> later you must clear the TPM again (see §7).

Reboot. This time you should **not** be asked for a passphrase:

```sh
dmesg | grep GKUT2
# expect: "GKUT2 rootfs marker found and matching - we are done."
geli list          # UsedKey: 1  ← the TPM-released key, not your passphrase
```

![Terminal after a normal boot](images/16-term-status.png)

`UsedKey: 1` is the proof: the disk was opened with the wrapped key, not with
what you typed.

---

## 5. Add the FIDO2 security key (optional but recommended)

Plug in your FIDO2 key. Build the small provisioning helper once:

```sh
cc -O2 -Wall -o /usr/local/bin/gkut2-fido2-provision \
    /root/tpm2-secure-boot/patch/script/gkut2-fido2-provision.c \
    -I/usr/local/include -L/usr/local/lib -lfido2 -lcrypto
```

Now re-run provisioning with `--fido2`. Add `--require-both` if you want
**mandatory two-factor unlock** (`TPM2 AND FIDO2` — without both factors, boot
falls straight to your recovery passphrase); omit `--require-both` if you want
`TPM2 OR FIDO2` fallback:

```sh
cd /root/tpm2-secure-boot/patch/script
# Mandatory composite (TPM2 AND FIDO2):
python3 setup_gkut2.py --geom ada0p3 --keyno 1 --fido2 --require-both --save-tpm-auth /root/tpm.auth
# Or fallback (TPM2 OR FIDO2):
python3 setup_gkut2.py --geom ada0p3 --keyno 1 --fido2 --save-tpm-auth /root/tpm.auth
```

![Provisioning output including the FIDO2 step](images/13-term-provision.png)

`hmac-secret` (non-resident, with optional `clientPin` prompt at boot) is used
by default; pass `--fido2-scheme largeblob` for legacy `largeBlobKey` tokens.
The helper asks you to **touch the key twice** (once to create the credential,
once to read the secret that locks the key). On a real key the light blinks;
press the button. Blobs appear under `/boot/efi/efi/freebsd/gkut2/fido2/`.

> Because re-provisioning without `--no-clear` re-runs `tpm2_clear`, do §4 and §5
> in one session or save the owner password with `--save-tpm-auth /root/tpm.auth`
> and pass `--no-clear --owner-auth-file /root/tpm.auth` on later updates.

### What boot looks like with the key

If the TPM policy ever stops matching (firmware update, loader rebuild, Secure
Boot change), the loader falls through to the key:

![Loader console using the FIDO2 key](images/14-term-fido2-boot.png)

Touch the key when asked and the machine boots.

### And with neither

Unplug the key, break the policy, and you get a plain-language banner followed
by the normal passphrase prompt:

![Loader console recovery banner](images/15-term-recovery.png)

Type the passphrase from §1.7. Nothing is lost.

---

## 6. Test all three ways (safely)

Do this once, while you still have the passphrase written down. The trick is to
temporarily hide the wrapped-key files — they are only copies, the disk itself
is untouched.

```sh
# save the current state
cd /boot/efi/efi/freebsd/gkut2
mkdir -p /root/gkut2-backup
cp -R . /root/gkut2-backup/

# TEST A: FIDO2 only (hide the TPM copy)
mv geli_key.enc /root/gkut2-backup/geli_key.enc.hidden
reboot
#   → touch the key when prompted; boots. Then restore:
#   mv /root/gkut2-backup/geli_key.enc.hidden geli_key.enc

# TEST B: passphrase only (hide both copies)
mv geli_key.enc /root/gkut2-backup/ ; mv fido2 /root/gkut2-backup/
reboot
#   → banner + passphrase prompt; type your passphrase; boots. Then restore:
#   mv /root/gkut2-backup/geli_key.enc . ; mv /root/gkut2-backup/fido2 .
```

After restoring, reboot once more and confirm `UsedKey: 1` again (§4).

> On a **root** disk you cannot `geli detach` to test the passphrase — the
> hiding trick above is the safe equivalent. Never test by deleting anything.

---

## 7. When things change (and how to recover)

| Situation | What happens | What to do |
|---|---|---|
| Firmware update / loader rebuild / Secure Boot change | TPM stops matching; FIDO2 or passphrase still boot | Re-provision once the new boot state is final: clear TPM, run `setup_gkut2.py --keyno 1 --fido2` again |
| Lost / broken FIDO2 key | TPM and passphrase still work | Provision a replacement key with `--fido2` (needs a TPM clear) |
| No TPM, or TPM disabled in firmware | FIDO2 and passphrase work | Enable TPM in firmware, or live with two factors |
| Machine will not boot at all | Boot the install media → **Live System**, attach with your passphrase (`geli attach`), restore `/boot/loader.efi.bak` and `/boot/kernel/kernel.orig` | See [`INSTALL.md`](INSTALL.md) §6 |
| `setup_gkut2.py` fails at `tpm2_clear` | TPM already owned from a previous run | Clear it first (lab: `lab/factory-reset.sh`); on real hardware use `tpm2_clear` with the platform auth your firmware allows |
| `FIDO2: no security key found` | Key not seen by the firmware | Plug it into a port the firmware drives (xHCI/EHCI); in QEMU use `qemu-xhci`, not `-usb` |
| Data disk does not auto-attach | GELI needs the BOOT flag for non-root volumes | `geli configure -b /dev/…` and `geom_eli_load="YES"` in `/boot/loader.conf` |

**The golden rule:** the passphrase in slot 0 is never touched by any of this.
As long as you have it, you can always get back in and re-provision.

---

## 8. What was verified, and what is left to your hardware

Verified in our QEMU lab (FreeBSD 15.1, OVMF, virtual TPM2, emulated CanoKey),
across both scratch GELI volumes (`sbe-clean`) and a full GELI-encrypted rootfs
(`sbe-geliroot` with `geli init -b -g` + `vtbd0p2.eli`):

- Composite `TPM2 + FIDO2` (`--require-both`, `hmac-secret`, ECC P-256 salted TPM2 session) → unlocks only when **both** TPM2 and CanoKey are valid (`UsedKey: 1`, including optional `clientPin`); missing either falls straight to recovery (`UsedKey: 0`).
- Fallback `OR` mode (`largeblob` / `hmac-secret`) → TPM2 boots unattended (`UsedKey: 1`); TPM copy hidden → `FIDO2: key released` (`UsedKey: 1`).
- Recovery path → composite/fallback banner + passphrase prompt (`UsedKey: 0`).

The installer screens above are real captures from the lab. On real hardware,
confirm with `dmesg | grep GKUT2` and `geli list` after §4, and keep the
backups from §3 until you have booted successfully a few times.

Deeper references: [`INSTALL.md`](INSTALL.md) (hardware quirks, rollback),
[`TPM2-UNLOCK.md`](TPM2-UNLOCK.md) (fresh / already-encrypted / root cases),
[`FIDO2-DESIGN.md`](FIDO2-DESIGN.md) (blob format, threat model, QEMU recipe),
[`SECURE-BOOT-KEYS.md`](SECURE-BOOT-KEYS.md) (optional Secure Boot),
[`VERIFICATION.md`](VERIFICATION.md) (the full evidence log).