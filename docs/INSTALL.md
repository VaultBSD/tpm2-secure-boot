# Install on a real FreeBSD 15.1 device

A step-by-step guide for someone new to FreeBSD. Every command here was run on a
clean FreeBSD 15.1 system to verify it works. Take it one section at a time.

**What you are building:** a patched kernel and EFI loader that can release a
GELI disk key from your TPM2 chip. After installing them, you configure the
unlock in `TPM2-UNLOCK.md`.

**Time:** ~20–40 minutes (mostly the kernel build). You will reboot twice.

---

## 0. Before you start

You need:
- A machine running **FreeBSD 15.1** (this guide matches `releng/15.1`; the patch
  also works on stable/15 and releng/15.2).
- A **TPM2** chip.
- Root access (`sudo`).
- A **spare disk or partition** to test on first (e.g. `ada1`, `da0`, `nvd0`).
  Do not experiment on your only copy of important data.
- Internet access (to fetch the source and packages).

### Check your TPM interface (important)

FreeBSD 15.1's kernel TPM driver only supports **TIS/FIFO** TPMs (ACPI ID
`MSFT0101`). Many newer machines use **CRB** TPMs (`MSFT0102`), which this driver
does **not** bind. The boot-time unlock still works with CRB (it talks to the
firmware, not the kernel driver), but **provisioning needs `/dev/tpm0`**, which
requires the kernel driver.

After you install the patched kernel (§4) and reboot, check:

```sh
ls /dev/tpm*          # you want /dev/tpm0
dmesg | grep -i tpm   # should show a tpm device attaching
```

If `/dev/tpm0` is missing, your TPM is probably CRB. Enter your firmware setup
(BIOS) and look for a **TPM interface** / **TPM 2.0 interface** option; switch it
from CRB to **FIFO/TIS**, save, reboot, and check again. (Not all firmware offers
this; if yours does not, provisioning on 15.1 needs CRB driver support added.)

---

## 1. Install the tools

```sh
sudo pkg install -y git python3 tpm2-tools
```

- `git` fetches the FreeBSD source.
- `python3` runs the patch and provisioning scripts.
- `tpm2-tools` talks to the TPM during provisioning.

(If you will also do Secure Boot, add `sbsigntools` — see `SECURE-BOOT-KEYS.md`.)

---

## 2. Get the FreeBSD source and the patch

```sh
# FreeBSD source (shallow clone = faster, smaller; enough to build):
sudo git clone --depth 1 --branch releng/15.1 https://git.FreeBSD.org/src.git /usr/src
```

Get this project's patch onto the machine. If you cloned this repository:

```sh
# from wherever you cloned VaultBSD/tpm2-secure-boot:
cp -r tpm2-secure-boot/patch ~/gkut2-patch
```

Apply the patch to the source tree:

```sh
cd ~/gkut2-patch
sudo python3 apply_patch.py --target-dir=/usr/src
# confirm the marker file exists:
ls /usr/src/.freebsd-patch-geli-password-from-tpm2-applied
```

The patch adds `options GKUT2` and enables the loader build. **releng/15.1's
GENERIC kernel config has no TPM driver line** — add it:

```sh
echo 'device tpm' | sudo tee -a /usr/src/sys/amd64/conf/GENERIC
```

---

## 3. Build the kernel and loader

```sh
# Kernel (a few minutes):
cd /usr/src
sudo bmake kernel KERNCONF=GENERIC -j$(sysctl -n hw.ncpu)

# EFI loader:
cd /usr/src/stand/efi/loader
sudo bmake
```

Check the build succeeded (no errors) and the loader contains the GKUT2 code:

```sh
strings /usr/obj/usr/src/amd64.amd64/stand/efi/loader/loader.efi | grep -c gkut2
# a number > 0 means the GKUT2 code is linked in
```

> If your firmware boots a different loader flavor (check `efibootmgr -v`), build
> all variants with `cd /usr/src/stand && sudo bmake` and use the matching
> `loader_*.efi`.

---

## 4. Install (with backups so you can undo)

```sh
# Install the patched kernel into its own slot:
cd /usr/src
sudo bmake installkernel KERNCONF=GENERIC INSTKERNNAME=gkut2

# Back up the current kernel, then swap in the patched one:
sudo cp /boot/kernel/kernel /boot/kernel/kernel.orig
sudo install -m 0755 /boot/gkut2/kernel /boot/kernel/kernel

# Back up BOTH loader copies, then install the patched loader:
sudo cp /boot/loader.efi /boot/loader.efi.bak
sudo cp /boot/efi/EFI/BOOT/bootx64.efi /boot/efi/EFI/BOOT/bootx64.efi.bak
L=/usr/obj/usr/src/amd64.amd64/stand/efi/loader/loader.efi
sudo install -m 0755 "$L" /boot/loader.efi
sudo install -m 0755 "$L" /boot/efi/EFI/BOOT/bootx64.efi

sudo reboot
```

> **PkgBase note:** if `installkernel` complains the kernel came from packages,
> the `INSTKERNNAME=gkut2` slot above is the workaround (it installs to
> `/boot/gkut2/` without touching the package database). The swap then replaces
> only the bare `kernel` file.

---

## 5. Confirm it works

After reboot, with no disk provisioned yet, the kernel prints a graceful message
because no TPM key has been set up:

```sh
dmesg | grep GKUT2
# expect: "GKUT2 - GELI Key from TPM2 was not used - OK."
ls /dev/tpm*        # /dev/tpm0 (see §0 if missing)
```

That message means the patched kernel **and** loader are running correctly.

**Next:** configure the actual disk unlock in [`TPM2-UNLOCK.md`](TPM2-UNLOCK.md)
(fresh volume, already-encrypted disk, or encrypted root). Optionally add Secure
Boot with [`SECURE-BOOT-KEYS.md`](SECURE-BOOT-KEYS.md).

---

## 6. Undo / rollback

If anything goes wrong, restore the backups and reboot:

```sh
sudo install -m 0755 /boot/kernel/kernel.orig /boot/kernel/kernel
sudo install -m 0755 /boot/loader.efi.bak /boot/loader.efi
sudo install -m 0755 /boot/efi/EFI/BOOT/bootx64.efi.bak /boot/efi/EFI/BOOT/bootx64.efi
sudo reboot
```

No TPM wipe is needed to roll back the kernel/loader.

---

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| No `/dev/tpm0` | CRB TPM — switch firmware TPM interface to FIFO/TIS (§0) |
| `apply_patch.py` refuses to run | already applied (marker exists); it is one-shot |
| Build errors in `gkut2cpm.c` | use this repo's `patch/` (it has the 15.x fixes), not upstream |
| `GKUT2 ... was not used - OK` after provisioning | PCR policy mismatch — re-provision on the current boot path (`TPM2-UNLOCK.md`) |
| Boot drops to single-user, ESP inconsistency | abrupt power loss corrupted the ESP; `fsck_msdosfs -y /dev/gpt/efiboot0` |
| Disk won't unlock after firmware update | PCR changed — re-provision; use your recovery passphrase meanwhile |