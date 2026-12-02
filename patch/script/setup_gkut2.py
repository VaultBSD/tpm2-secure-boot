#!/usr/bin/env python3

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from argparse import ArgumentParser


DIGEST_SIZES = {
    'sha1': 20,
    'sha256': 32,
    'sha384': 48,
    'sha512': 64,
}


def create_parser():
    parser = ArgumentParser()
    parser.add_argument('--efi-target-dir', type=str, default='/boot/efi/efi/freebsd/gkut2')
    parser.add_argument('--geom', type=str)
    parser.add_argument('--nbits', type=int, default=256)
    parser.add_argument('--pcr-policy', type=str, default='sha256:0,2,4,7,8')
    parser.add_argument('--cap-pcr', type=int, default=8,
        help='PCR index zeroed in policy (capped at boot before kernel; default 8)')
    parser.add_argument('--marker-filename', type=str, default='/.gkut2_rootfs_marker')
    parser.add_argument('--iv-nbits', type=int, default=128)
    parser.add_argument('--no-geli', action='store_true')
    parser.add_argument('--geli-key-nbits', type=int, default=512)
    parser.add_argument('--keyno', type=int, nargs='+', default=[0])
    parser.add_argument('--no-clear', action='store_true',
        help='do not run tpm2_clear / tpm2_changeauth on the TPM')
    parser.add_argument('--owner-auth-file', type=str, default=None,
        help='existing TPM owner auth file when using --no-clear')
    parser.add_argument('--save-tpm-auth', type=str, default=None,
        help='write generated TPM owner/endorsement/lockout auth to this 0600 file')
    parser.add_argument('--fido2', action='store_true',
        help='also provision a FIDO2 security key factor')
    parser.add_argument('--fido2-provision-bin', type=str, default='gkut2-fido2-provision')
    parser.add_argument('--fido2-device', type=str, default=None,
        help='FIDO2 HID device (auto-discovered if omitted)')
    parser.add_argument('--fido2-scheme', choices=['hmac-secret', 'largeblob'],
        default='hmac-secret', help='CTAP2 extension used by FIDO2 (default: hmac-secret)')
    parser.add_argument('--fido2-pin', type=str, default=None,
        help='FIDO2 PIN (optional; prompted interactively if token has a PIN)')
    parser.add_argument('--require-both', action='store_true',
        help='composite policy: XOR-split the GELI key between TPM2 and FIDO2; '
             'both factors are then required to unlock (needs --fido2)')
    return parser


def detect_geom():
    out = subprocess.check_output(['geli', 'list']).decode('utf-8').strip()
    geoms = [ln.split()[-1][:-len('.eli')] for ln in out.split('\n') if 'Geom name:' in ln]
    if not geoms:
        raise RuntimeError('No attached .eli geom found; pass --geom explicitly')
    return geoms[0]


def random_bytes(n):
    return subprocess.check_output(['openssl', 'rand', str(n)])


def parse_pcr_policy(spec):
    if ':' not in spec:
        raise ValueError(f'Invalid PCR policy spec {spec!r} (expected alg:idx,idx,...)')
    alg, idx_str = spec.split(':', 1)
    alg = alg.strip().lower()
    if alg not in DIGEST_SIZES:
        raise ValueError(f'Unsupported PCR hash algorithm {alg!r}')
    pcrs = [int(x.strip()) for x in idx_str.split(',') if x.strip()]
    if not pcrs:
        raise ValueError(f'No PCR indices in policy spec {spec!r}')
    return alg, sorted(set(pcrs))


def adjust_cap_pcr(pcrvalues_path, pcr_policy, cap_pcr):
    alg, sorted_pcrs = parse_pcr_policy(pcr_policy)
    digest_len = DIGEST_SIZES[alg]
    with open(pcrvalues_path, 'rb') as f:
        data = bytearray(f.read())
    expected_len = len(sorted_pcrs) * digest_len
    if len(data) != expected_len:
        raise RuntimeError(
            f'.pcrvalues size {len(data)} != expected {expected_len} '
            f'({len(sorted_pcrs)} PCRs x {digest_len} B)')
    if cap_pcr not in sorted_pcrs:
        print(f'Note: cap PCR {cap_pcr} not in {pcr_policy}; leaving PCR values unchanged.')
        return
    idx = sorted_pcrs.index(cap_pcr)
    off = idx * digest_len
    data[off:off + digest_len] = b'\x00' * digest_len
    with open(pcrvalues_path, 'wb') as f:
        f.write(data)


def wipe_file(path):
    if os.path.exists(path):
        sz = os.path.getsize(path)
        with open(path, 'r+b') as f:
            f.write(b'\x00' * sz)
            f.flush()
            f.truncate()


def check_tmp_cow_warning(tmpdir):
    try:
        out = subprocess.check_output(['df', '-T', tmpdir], text=True)
        lines = out.strip().splitlines()
        if len(lines) >= 2:
            fstype = lines[1].split()[1].lower()
            if fstype not in ('tmpfs', 'mfs', 'ramfs'):
                print(f'Warning: temporary directory {tmpdir} is on {fstype} (not tmpfs); '
                      'consider mounting tmpfs on /tmp for stronger key-wipe hygiene.',
                      file=sys.stderr)
    except Exception:
        pass


def main():
    parser = create_parser()
    args = parser.parse_args()

    if args.require_both and not args.fido2:
        parser.error('--require-both needs --fido2 (the key is split between '
                     'the TPM2 and the FIDO2 factor)')

    if (args.fido2 or args.require_both) and args.geli_key_nbits != 512:
        parser.error('--fido2 and --require-both require --geli-key-nbits=512 (64 bytes)')

    if args.no_clear and args.save_tpm_auth:
        parser.error('--save-tpm-auth cannot be combined with --no-clear')

    os.makedirs(args.efi_target_dir, exist_ok=True)

    geom = args.geom or detect_geom()
    print('ELI geom:', geom)

    print('Generating GELI key...')
    newkey = random_bytes(args.geli_key_nbits // 8)

    print('Generating salt, TPM2 owner password, primary key auth value...')
    newsalt, newownerpass, symauthvalue = [random_bytes(args.nbits // 8) for _ in range(3)]

    print('Generating IV...')
    iv = random_bytes(args.iv_nbits // 8)

    with tempfile.TemporaryDirectory() as d:
        os.chmod(d, 0o700)
        check_tmp_cow_warning(d)
        stage_dir = os.path.join(d, 'esp_stage')
        os.makedirs(stage_dir, exist_ok=True)

        secret_files = ['.newkey', '.newownerpass', '.symauthvalue', '.tpmshare', '.fidoshare']
        try:
            for fnam, data in {
                '.newkey': newkey,
                '.newownerpass': newownerpass,
                '.symauthvalue': symauthvalue,
            }.items():
                p = os.path.join(d, fnam)
                with open(p, 'wb') as f:
                    f.write(data)
                os.chmod(p, 0o600)

            with open(os.path.join(stage_dir, 'salt'), 'wb') as f:
                f.write(newsalt)
            with open(os.path.join(stage_dir, 'iv'), 'wb') as f:
                f.write(iv)
            with open(os.path.join(stage_dir, 'policy_pcr'), 'w') as f:
                f.write(args.pcr_policy)
            with open(os.path.join(stage_dir, 'mode'), 'w') as f:
                f.write('and' if args.require_both else 'or')

            # Composite policy: K = T XOR F. Each factor wraps one random share,
            # so neither the TPM blob nor the FIDO2 blob alone reveals K.
            tpm_input = fido_input = os.path.join(d, '.newkey')
            if args.require_both:
                print('Splitting GELI key into TPM2 and FIDO2 shares...')
                tpm_share = random_bytes(len(newkey))
                fido_share = bytes(a ^ b for a, b in zip(newkey, tpm_share))
                for fnam, data in {'.tpmshare': tpm_share, '.fidoshare': fido_share}.items():
                    p = os.path.join(d, fnam)
                    with open(p, 'wb') as f:
                        f.write(data)
                    os.chmod(p, 0o600)
                tpm_input = os.path.join(d, '.tpmshare')
                fido_input = os.path.join(d, '.fidoshare')

            # Provision FIDO2 BEFORE mutating TPM state or GELI slots so any
            # FIDO2 error/abort leaves the system untouched.
            if args.fido2:
                print('Provisioning FIDO2 security key factor...')
                cmd = [
                    args.fido2_provision_bin,
                    '-k', fido_input,
                    '-g', stage_dir,
                    '-s', args.fido2_scheme,
                ]
                if args.fido2_device:
                    cmd.extend(['-d', args.fido2_device])
                if args.fido2_pin:
                    cmd.extend(['-p', args.fido2_pin])
                subprocess.check_call(cmd)

            owner_auth_spec = None
            if not args.no_clear:
                print('Clearing TPM2...')
                subprocess.check_output(['tpm2_clear'])

                print('Taking ownership of TPM2...')
                for hier in ['owner', 'endorsement', 'lockout']:
                    subprocess.check_output([
                        'tpm2_changeauth',
                        '-c', hier, 'file:' + os.path.join(d, '.newownerpass')
                    ])
                owner_auth_spec = 'file:' + os.path.join(d, '.newownerpass')
                if args.save_tpm_auth:
                    fd = os.open(args.save_tpm_auth, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, 'wb') as f:
                        f.write(newownerpass)
            elif args.owner_auth_file:
                owner_auth_spec = 'file:' + args.owner_auth_file

            print('Reading PCRs...')
            subprocess.check_output([
                'tpm2_pcrread',
                args.pcr_policy,
                '-o', os.path.join(d, '.pcrvalues')
            ])

            print('Adjusting cap PCR...')
            adjust_cap_pcr(os.path.join(d, '.pcrvalues'), args.pcr_policy, args.cap_pcr)

            print('Generating policy digest...')
            subprocess.check_output([
                'tpm2_createpolicy',
                '-L', os.path.join(d, '.policydigest'),
                '--policy-pcr',
                '-l', args.pcr_policy,
                '-f', os.path.join(d, '.pcrvalues')
            ])

            print('Creating ECC P-256 primary key...')
            cp_cmd = [
                'tpm2_createprimary',
                '-G', 'ecc256',
                '-c', os.path.join(d, '.primarycontext'),
                '-a', 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|decrypt|noda',
            ]
            if owner_auth_spec:
                cp_cmd.extend(['-P', owner_auth_spec])
            subprocess.check_output(cp_cmd)

            if args.no_clear:
                evict_cmd = ['tpm2_evictcontrol', '-c', '0x81000000']
                if owner_auth_spec:
                    evict_cmd.extend(['-P', owner_auth_spec])
                subprocess.run(evict_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            print('Persisting primary key...')
            pers_cmd = ['tpm2_evictcontrol', '-c', os.path.join(d, '.primarycontext'), '0x81000000']
            if owner_auth_spec:
                pers_cmd.extend(['-P', owner_auth_spec])
            subprocess.check_output(pers_cmd)
            subprocess.run(['tpm2_flushcontext', '-t'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            with open(os.path.join(stage_dir, 'primary_handle'), 'w') as f:
                f.write('0x%08X' % 0x81000000)

            print('Creating symmetric key...')
            subprocess.check_output([
                'tpm2_create',
                '-C', '0x81000000',
                '-G', 'aes128cfb',
                '-a', 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|decrypt|sign',
                '-u', os.path.join(stage_dir, 'sym.pub'),
                '-r', os.path.join(stage_dir, 'sym.priv'),
                '-p', 'file:' + os.path.join(d, '.symauthvalue'),
                '-L', os.path.join(d, '.policydigest'),
                '-c', os.path.join(d, '.symcontext')
            ])

            print('Encrypting GELI key...')
            subprocess.check_output([
                'tpm2_encryptdecrypt',
                '-c', os.path.join(d, '.symcontext'),
                '-p', 'file:' + os.path.join(d, '.symauthvalue'),
                '-t', os.path.join(stage_dir, 'iv'),
                '-o', os.path.join(stage_dir, 'geli_key.enc'),
                tpm_input
            ])
            subprocess.run(['tpm2_flushcontext', '-t'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            print('Installing ESP artifacts...')
            for item in os.listdir(stage_dir):
                src = os.path.join(stage_dir, item)
                dst = os.path.join(args.efi_target_dir, item)
                if os.path.isdir(src):
                    if os.path.exists(dst):
                        shutil.rmtree(dst)
                    shutil.copytree(src, dst)
                else:
                    shutil.copy2(src, dst)

            print('Generating rootfs marker...')
            sha256 = hashlib.sha256()
            sha256.update(newsalt)
            sha256.update(newkey)
            new_passphrase_marker = sha256.digest()
            with open(args.marker_filename, 'wb') as f:
                f.write(new_passphrase_marker)
            os.chmod(args.marker_filename, 0o600)

            if not args.no_geli:
                print('Modifying GELI key slot...')
                for i in args.keyno:
                    subprocess.check_output([
                        'geli', 'setkey',
                        '-n', str(i),
                        '-P',
                        '-K', os.path.join(d, '.newkey'),
                        geom
                    ])
        finally:
            for fnam in secret_files:
                wipe_file(os.path.join(d, fnam))

    print('Success!')


if __name__ == '__main__':
    main()
