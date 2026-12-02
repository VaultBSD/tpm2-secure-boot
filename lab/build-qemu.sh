#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Build QEMU with every feature this project needs, in one command:
#   KVM, TPM emulator backend (tpm-tis + -tpmdev emulator), canokey (FIDO2 /
#   CTAP2 with the largeBlobKey extension), OpenGL/egl-headless, VNC, libusb
#   passthrough, slirp user-net, virtio, qcow2.
#
# It first builds + installs libcanokey-qemu (the canokey device needs it at
# QEMU build time), then fetches and builds QEMU against it.
#
# Usage:
#   ./build-qemu.sh                 # defaults below
#   QEMU_VERSION=v11.1.4 PREFIX=/usr/local JOBS=32 ./build-qemu.sh
#
# Re-runnable: existing clones are reused; QEMU is checked out to QEMU_VERSION.
# Tested on Arch / CachyOS / Manjaro (pacman). Other distros: install the QEMU
# build deps yourself, then run with SKIP_DEPS=1.
set -euo pipefail

QEMU_VERSION=${QEMU_VERSION:-v11.1.4}
PREFIX=${PREFIX:-/usr/local}
WORKDIR=${WORKDIR:-/tmp/vaultbsd-qemu-build}
JOBS=${JOBS:-$(nproc)}
SKIP_DEPS=${SKIP_DEPS:-0}
CANOKEY_REPO=${CANOKEY_REPO:-https://github.com/canokeys/canokey-qemu}
QEMU_REPO=${QEMU_REPO:-https://gitlab.com/qemu-project/qemu.git}

log() { printf '\n=== %s ===\n' "$*"; }

# Use sudo only when the install prefix needs root (a user-writable prefix
# like $HOME/.local needs none). Override with SUDO=... if required.
if [[ -w $PREFIX || ( ! -e $PREFIX && -w ${PREFIX%/*} ) ]]; then
    SUDO=${SUDO-}
else
    SUDO=${SUDO-sudo}
fi

# Some distros ship a broken cmake (e.g. segfaults on --version). Detect it and
# fall back to a known-good cmake from the PyPI wheel via uv.
CMAKE=${CMAKE:-cmake}
if ! "$CMAKE" --version >/dev/null 2>&1; then
    log "system cmake is broken; installing a working cmake via uv"
    command -v uv >/dev/null 2>&1 || { echo "Need a working cmake (or uv to fetch one)." >&2; exit 1; }
    uv tool install cmake >/dev/null 2>&1 || true
    CMAKE="$HOME/.local/bin/cmake"
    "$CMAKE" --version >/dev/null 2>&1 || { echo "No working cmake available." >&2; exit 1; }
fi

# --- 1. build dependencies (pacman) -----------------------------------------
if [[ $SKIP_DEPS != 1 ]]; then
    if command -v pacman >/dev/null 2>&1; then
        log "install build dependencies (pacman)"
        sudo pacman -S --needed --noconfirm \
            base-devel git cmake ninja meson pkgconf python \
            glib2 pixman zlib libusb libslirp libepoxy mesa libdrm dtc \
            libaio liburing capstone virglrenderer libpng zstd lzo snappy
    else
        echo "No pacman found. Install QEMU build deps manually, then re-run with SKIP_DEPS=1." >&2
        exit 1
    fi
fi

mkdir -p "$WORKDIR"
cd "$WORKDIR"

# --- 2. libcanokey-qemu (FIDO2 virtual key) ---------------------------------
log "build + install libcanokey-qemu -> $PREFIX"
[[ -d canokey-qemu ]] || git clone --recursive "$CANOKEY_REPO"

# canokey's tf-psa-crypto codegen needs python jsonschema + jinja2 (with a
# matching rpds-py ABI). Prefer system packages; else use a uv venv (python 3.12
# has compatible wheels) and point cmake at it.
CANOKEY_PY_ARGS=()
if ! python3 -c 'import jsonschema, jinja2' 2>/dev/null; then
    log "providing python jsonschema + jinja2 (for canokey codegen)"
    if command -v pacman >/dev/null 2>&1 && [[ $SKIP_DEPS != 1 ]]; then
        sudo pacman -S --needed --noconfirm python-jsonschema python-jinja || true
    fi
    if ! python3 -c 'import jsonschema, jinja2' 2>/dev/null; then
        command -v uv >/dev/null 2>&1 || { echo "Need python jsonschema+jinja2 (or uv)." >&2; exit 1; }
        if ! "$WORKDIR/pyenv/bin/python" -c 'import jsonschema, jinja2' 2>/dev/null; then
            uv venv --clear --python 3.12 "$WORKDIR/pyenv" >/dev/null 2>&1 || true
            uv pip install --python "$WORKDIR/pyenv/bin/python" jsonschema jinja2 >/dev/null 2>&1 || true
        fi
        "$WORKDIR/pyenv/bin/python" -c 'import jsonschema, jinja2' 2>/dev/null || { echo "venv codegen deps failed." >&2; exit 1; }
        CANOKEY_PY_ARGS=(-DPython3_EXECUTABLE="$WORKDIR/pyenv/bin/python")
    fi
fi

# canokey bug: the gitrev target runs `git describe` in the BUILD dir and uses a
# bare `>>` redirect that cmake misparses (it even `cd`s into the header file).
# Replace the whole target with a robust bash -c + VERBATIM form using git -C.
python3 - "$WORKDIR/canokey-qemu/canokey-core/CMakeLists.txt" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p).read()
new = (
    'add_custom_target(gitrev\n'
    '        COMMAND bash -c "cp \'${CMAKE_CURRENT_SOURCE_DIR}/${gitrev_in}\' \'${CMAKE_CURRENT_SOURCE_DIR}/${gitrev}\'; '
    'git -C \'${CMAKE_CURRENT_SOURCE_DIR}\' describe --always --tags --long --abbrev=8 --dirty '
    '>> \'${CMAKE_CURRENT_SOURCE_DIR}/${gitrev}\' 2>/dev/null || echo canokey-qemu '
    '>> \'${CMAKE_CURRENT_SOURCE_DIR}/${gitrev}\'"\n'
    '        VERBATIM\n'
    '    )'
)
s2 = re.sub(r'add_custom_target\(\s*gitrev\b.*?\n    \)', new, s, count=1, flags=re.S)
open(p, "w").write(s2 if s2 != s else s)
PY

# canokey bug: USBD_ConfigurationDescriptor() reports a length that always
# includes the optional (disabled) keyboard interface, i.e. 32 bytes more than
# the descriptor it returns. OVMF trust the length, rejects the descriptor and
# never configures the HID endpoints, so the FIDO2 key answers on EP0 but has
# no usable interrupt pipes. Report the real wTotalLength instead.
python3 - "$WORKDIR/canokey-qemu/canokey-core/interfaces/USB/device/usbd_desc.c" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p).read()
new = ('*length = (uint16_t)(global_buffer[2] | (global_buffer[3] << 8));\n')
s2 = re.sub(r'\*length\s*=\s*USB_LEN_CFG_DESC.*?;\n', new, s, count=1, flags=re.S)
if s2 == s and new not in s:
    sys.exit("canokey config descriptor length pattern not found")
open(p, "w").write(s2)
PY

"$CMAKE" -S canokey-qemu -B canokey-build \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_BUILD_TYPE=Release "${CANOKEY_PY_ARGS[@]}"
"$CMAKE" --build canokey-build -j"$JOBS"
$SUDO "$CMAKE" --install canokey-build

# --- 3. QEMU source ---------------------------------------------------------
log "fetch QEMU $QEMU_VERSION"
[[ -d qemu ]] || git clone "$QEMU_REPO" qemu
git -C qemu fetch --tags origin
git -C qemu checkout "$QEMU_VERSION"
# keycodemapdb/softfloat/etc. are meson subprojects (auto-fetched). Only roms
# are git submodules; init seabios (default BIOS) non-recursively. A full
# --recursive init drags in edk2/openssl/u-boot — huge and unneeded for x86_64.
git -C qemu submodule update --init roms/seabios

# --- 4. configure -----------------------------------------------------------
log "configure QEMU (prefix=$PREFIX)"
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig:$PREFIX/lib64/pkgconfig:${PKG_CONFIG_PATH:-}"
( cd qemu && ./configure \
    --prefix="$PREFIX" \
    --target-list=x86_64-softmmu \
    --extra-ldflags="-Wl,-rpath,$PREFIX/lib" \
    --enable-kvm \
    --enable-tpm \
    --enable-canokey \
    --enable-opengl \
    --enable-vnc \
    --enable-libusb \
    --enable-slirp \
    --enable-linux-aio \
    --disable-werror )

# --- 5. build + install -----------------------------------------------------
log "build QEMU (-j$JOBS)"
make -C qemu -j"$JOBS"
$SUDO make -C qemu install

# --- 6. verify --------------------------------------------------------------
log "verify"
QEMU="$PREFIX/bin/qemu-system-x86_64"
export LD_LIBRARY_PATH="$PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
"$QEMU" --version | head -1
echo "--- canokey device:"
"$QEMU" -device canokey,help
echo "--- required devices present:"
"$QEMU" -device help 2>/dev/null | grep -iE 'canokey|tpm-tis|usb-host|virtio-blk|virtio-net' || true
echo "--- TPM backend:"
"$QEMU" -tpmdev help 2>&1 | grep -iE 'emulator|passthrough' || true

cat <<EOF

Done. QEMU installed to $PREFIX/bin/qemu-system-x86_64.
Ensure $PREFIX/bin is FIRST in PATH so it shadows the distro QEMU:
    export PATH="$PREFIX/bin:\$PATH"
Then run the lab with the canokey FIDO2 key, e.g.:
    qemu-system-x86_64 -device qemu-xhci,id=xhci \\
        -device canokey,bus=xhci.0,file=\$HOME/.canokey-file ...
(or SBE_FIDO2_KEY=1 ./run-secure-boot.sh sbe-test). Use qemu-xhci, not -usb:
OVMF's UHCI driver cannot send interrupt OUT transfers, so CTAPHID would fail.
EOF