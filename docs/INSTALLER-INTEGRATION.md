# Integrating Secure Boot + TPM2 disk encryption into the FreeBSD installer

This guide explains how to make `bsdinstall` set up GELI encryption unlocked by
TPM2 (and optionally UEFI Secure Boot) **during installation**. It is written
for someone comfortable editing installer media; the post-install path in
`INSTALL.md` is simpler if you just want one machine working.

> **Proof status:** the `bsdinstall` hook names and GELI variables below are
> verified against the FreeBSD 15.1 source (`usr.sbin/bsdinstall/`). The
> end-to-end custom-media recipe is a **design guide** — build and test it on
> your media before relying on it. The TPM2 provisioning step itself is proven
> (see `INSTALL.md` / `TPM2-UNLOCK.md`).

## 1. What bsdinstall already does

- **GELI encryption is built in.** For ZFS, the `zfsboot` script encrypts the
  pool when `ZFSBOOT_ENCRYPT=yes` (key file default
  `ZFSBOOT_GELI_KEY_FILE=/boot/encryption.key`). For UFS, the partition editor
  (`partedit`) offers an "Encrypt" option. So the installer can already create
  an encrypted root — what it does **not** do is wrap that key with TPM2 or
  configure Secure Boot. That is what we add.
- **Official extension hooks.** `bsdinstall` runs local hook scripts if they
  exist (verified in `scripts/auto` and friends):

  | Hook (in `/usr/libexec/bsdinstall/`) | When it runs |
  |---|---|
  | `local.pre-everything` | before anything else |
  | `local.pre-fetch` | before fetching distributions |
  | `local.pre-partition` | before partitioning |
  | `local.pre-configure` | before system configuration |
  | `local.post-configure` | **after configuration, at the end** |

  Each is invoked as `sh /usr/libexec/bsdinstall/local.<name> "$BSDINSTALL_CHROOT"`,
  where `$BSDINSTALL_CHROOT` is the mount point of the system being installed.
  `local.post-configure` is the natural place to install our kernel/loader and
  stage first-boot provisioning.

## 2. The crucial PCR timing rule

TPM2 provisioning bakes the **current** PCR values (0,2,4,7,8) into the key
policy. PCR4 is the hash of the EFI loader that runs; PCR0/2/7/8 are firmware
and boot-path measurements. **The installer environment measures differently
from the installed system's normal boot.** Therefore:

- **Do NOT run `setup_gkut2.py` inside the installer.** Its PCRs would not match
  the installed system's boot, and the key would never release.
- **Install** the encrypted root + patched kernel + patched (and signed) loader
  during installation.
- **Provision TPM2 on the first boot of the installed system**, when the real
  firmware + loader + boot order are in effect. Automate this with a one-shot
  `rc.d` script (below) or do it manually per `TPM2-UNLOCK.md`.

## 3. Recipe: custom installer media

### 3.1 What to put on the media

The installer runs from a memory filesystem (`mfsroot`). To carry our files,
add to the installer media:

- the patched kernel (`kernel` with `options GKUT2` + `device tpm`) and patched
  EFI loader (`loader.efi`, signed if doing Secure Boot),
- `setup_gkut2.py` and `tpm2-tools` (or a static `tpm2` binary) for first boot,
- a `local.post-configure` hook,
- a first-boot `rc.d` provisioning script.

Build the kernel/loader on a FreeBSD 15.1 build machine per `INSTALL.md` §2–3,
then copy the artifacts into your media customization.

### 3.2 `local.post-configure` hook (runs at end of install)

```sh
#!/bin/sh
# /usr/libexec/bsdinstall/local.post-configure
# $1 = BSDINSTALL_CHROOT (the installed system's mount point)
set -eu
CHROOT=$1
MEDIA=/usr/local/share/vaultbsd     # where you staged artifacts on the media

# 1. Install the patched kernel + loader into the new system.
install -m 0755 "$MEDIA/kernel"     "$CHROOT/boot/kernel/kernel"
install -m 0755 "$MEDIA/loader.efi" "$CHROOT/boot/loader.efi"
install -m 0755 "$MEDIA/loader.efi" "$CHROOT/boot/efi/EFI/BOOT/bootx64.efi"

# 2. Stage the provisioning tool + a first-boot one-shot rc script.
install -m 0755 "$MEDIA/setup_gkut2.py" "$CHROOT/usr/local/sbin/setup_gkut2.py"
install -m 0755 "$MEDIA/vaultbsd-firstboot" "$CHROOT/usr/local/etc/rc.d/vaultbsd-firstboot"

# 3. Enable the first-boot provisioning (runs once, on the real boot path).
sysrc -R "$CHROOT" vaultbsd_firstboot_enable=YES
```

### 3.3 First-boot one-shot provisioning (`rc.d`)

```sh
#!/bin/sh
# /usr/local/etc/rc.d/vaultbsd-firstboot
# PROVIDE: vaultbsd-firstboot
# REQUIRE: LOGIN
# KEYWORD: firstboot
. /etc/rc.subr
name=vaultbsd_firstboot
rcvar=vaultbsd_firstboot_enable
start_cmd=vaultbsd_firstboot_run
vaultbsd_firstboot_run()
{
    # Only provision once. Marker prevents re-running (setup is one-shot per TPM).
    [ -f /var/db/vaultbsd-provisioned ] && return 0
    # The GELI root is already attached by the loader/installer; find the geom.
    geom=$(geli list | awk '/Geom name/{print $3; exit}' | sed 's/\.eli$//')
    /usr/local/bin/python3 /usr/local/sbin/setup_gkut2.py --geom="$geom" \
        && touch /var/db/vaultbsd-provisioned
    # Disable ourselves so subsequent boots are normal.
    sysrc vaultbsd_firstboot_enable=NO
}
load_rc_config $name
run_rc_command "$1"
```

> The `KEYWORD: firstboot` + marker make this run once. After it succeeds,
> reboot: the loader now releases the GELI key from TPM2 automatically.

### 3.4 Secure Boot during install

- **Sign** the loader with your db key when building the media (`sbsign`), so
  the installed `bootx64.efi`/`loader.efi` are already signed.
- **Enrollment** of PK/KEK/db is firmware-specific and generally cannot be
  automated from the installer on vendor firmware. Two options:
  - Enroll keys in the firmware setup UI before/after install (see
    `SECURE-BOOT-KEYS.md`), then the first-boot provisioning bakes PCR7 with
    Secure Boot active.
  - On firmware that supports it, enroll via `efi-updatevar`/`efibootmgr` from
    the installed system (requires Setup Mode / custom-key permission).
- Because enrolling keys changes PCR7, **provision after enrollment** (the
  first-boot script runs on the real, enrolled boot path — correct by design).

## 4. Simpler alternative: post-install setup

If you do not want to customize installer media:

1. Install FreeBSD normally, **choosing GELI encryption** in `bsdinstall`
   (ZFS "Encrypt" or UFS encrypt option). Remember the passphrase.
2. Boot the installed system, follow `INSTALL.md` to install the patched
   kernel + loader.
3. Follow `TPM2-UNLOCK.md` §"Already-encrypted disk" to wrap the existing GELI
   key with TPM2 (keeping your passphrase as a recovery key slot).
4. Optionally enroll Secure Boot keys (`SECURE-BOOT-KEYS.md`) and re-provision.

This achieves the same result without touching installer media, and is the
recommended path for a first deployment.

## 5. Caveats

- **Installer kernel needs `device tpm`** for any in-installer TPM access; the
  stock installer kernel may lack it. Since we provision on first boot (not in
  the installer), this only matters if you add in-installer TPM steps.
- **CRB TPMs:** the 15.1 kernel `tpm(4)` is TIS-only (`MSFT0101`). First-boot
  provisioning needs `/dev/tpm0`; see `INSTALL.md` §0.
- **One-shot provisioning:** `setup_gkut2.py` runs `tpm2_clear`; the first-boot
  marker prevents accidental re-runs. Re-provisioning requires clearing the TPM.
- **Recovery:** always keep a passphrase key slot (`TPM2-UNLOCK.md`) so a failed
  TPM / changed firmware does not lock you out of the disk.