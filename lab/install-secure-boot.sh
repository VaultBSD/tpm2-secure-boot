#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Create the secure-boot-tpm2 build and test guests.
#
#   sbe-build  plain FreeBSD 15.1 cloud image; builds kernels/sources.
#   sbe-test   same image, but at launch time (run-secure-boot.sh) it gets
#              OVMF secure-boot firmware, a virtual TPM2 and a VNC console.
#
# State lives under .qemu/secure-boot-tpm2/ next to the shared base image.
# Rerunning preserves existing disks, seed ISOs and the SSH identity.
set -euo pipefail
umask 077

REPO=$(realpath -e -- "$(dirname -- "${BASH_SOURCE[0]}")/..")
STATE="$REPO/.qemu/secure-boot-tpm2"
KEY="$STATE/id_ed25519"

IMAGE=FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2
IMAGE_SHA256=e4ca4db889f8559c9b9dfcacc70405c038476f4b6d41649b152d3809a2ed9e1f

for tool in curl xz qemu-img ssh-keygen python3 xorriso git; do
    command -v "$tool" >/dev/null || { echo "Missing host tool: $tool" >&2; exit 1; }
done
mkdir -p "$STATE"
BASE="$STATE/$IMAGE"

if [[ ! -f $BASE ]]; then
    echo "Downloading base image (one-time, shared by both VMs)..."
    curl -fL --retry 3 --continue-at - -o "$STATE/$IMAGE.xz" \
        "https://download.freebsd.org/releases/VM-IMAGES/15.1-RELEASE/amd64/Latest/$IMAGE.xz"
    python3 - "$STATE/$IMAGE.xz" "$IMAGE_SHA256" <<'PY'
import hashlib, sys
with open(sys.argv[1], 'rb') as f:
    if hashlib.file_digest(f, 'sha256').hexdigest() != sys.argv[2]:
        sys.exit('FreeBSD image SHA256 mismatch; remove the cached .xz and retry')
PY
    xz -dc "$STATE/$IMAGE.xz" > "$BASE.part"
    qemu-img check -f qcow2 "$BASE.part"
    mv "$BASE.part" "$BASE"
    rm -f "$STATE/$IMAGE.xz"
    chmod 400 "$BASE"
fi
echo "Base image ready: $BASE"

[[ -f $KEY ]] || ssh-keygen -q -t ed25519 -N '' -C sbe-qemu -f "$KEY"

mk_seed() {
    local VM=$1
    local dir; dir=$(mktemp -d /tmp/sbe-seed.XXXXXX)
    printf 'instance-id: %s\nlocal-hostname: %s\n' "$VM" "$VM" > "$dir/meta-data"
    cat > "$dir/user-data" <<EOF
#!/bin/sh
set -eu
exec > /var/log/sbe-init.log 2>&1
if ! pw usershow sbe >/dev/null 2>&1; then
    pw useradd sbe -m -s /bin/sh
fi
pw usermod sbe -G wheel -w none
pw usermod root -w none
install -d -m 700 /root/.ssh /home/sbe/.ssh
sysrc hostname=$VM
sysrc sshd_enable=YES
sysrc growfs_enable=YES
cat >> /boot/loader.conf <<'LC'
autoboot_delay="1"
LC
sed -i '' -E '/^[[:space:]#]*(PermitRootLogin|PasswordAuthentication)[[:space:]]/d' /etc/ssh/sshd_config
cat >> /etc/ssh/sshd_config <<'SSH'
PermitRootLogin prohibit-password
PasswordAuthentication no
SSH
cat > /root/.ssh/authorized_keys <<'AK'
$(cat "$KEY.pub")
AK
install -m 600 /root/.ssh/authorized_keys /home/sbe/.ssh/authorized_keys
chown -R sbe:sbe /home/sbe/.ssh
env ASSUME_ALWAYS_YES=yes pkg bootstrap
pkg install -y sudo
install -d -m 750 /usr/local/etc/sudoers.d
echo '%wheel ALL=(ALL:ALL) NOPASSWD: ALL' > /usr/local/etc/sudoers.d/sbe
chmod 440 /usr/local/etc/sudoers.d/sbe
/usr/local/sbin/visudo -cf /usr/local/etc/sudoers.d/sbe
touch /var/db/sbe-ready
EOF
    xorriso -as mkisofs -quiet -V cidata -o "$dir/seed.iso" "$dir"
    local iso="$STATE/$VM/seed.iso"
    if [[ -f $iso ]]; then
        # Only replace when the guest may still need the seed (first boot).
        cmp -s "$dir/seed.iso" "$iso" || install -m 600 "$dir/seed.iso" "$iso"
    else
        mkdir -p "$STATE/$VM"
        install -m 600 "$dir/seed.iso" "$iso"
    fi
    rm -rf "$dir"
}

for VM in sbe-build sbe-test; do
    dst="$STATE/$VM/disk.qcow2"
    if [[ -f $dst ]]; then
        echo "$VM already installed: $dst"
        continue
    fi
    mkdir -p "$STATE/$VM"
    # Note: the 15.1 base image carries no TPM device in GENERIC; the test
    # VM boots fine on it, but a GKUT2 kernel build must add the TPM lines.
    mk_seed "$VM"
    backing=$(realpath --relative-to="$STATE/$VM" -- "$BASE")
    qemu-img create -f qcow2 -F qcow2 -b "$backing" "$dst" 200G
    case "$VM" in
        sbe-build) sshport=2232 ;;
        sbe-test)  sshport=2233 ;;
    esac
    echo "Installed $VM ($dst); SSH 127.0.0.1:$sshport, identity $KEY"
done
