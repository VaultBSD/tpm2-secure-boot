/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Provision a FIDO2 security key as a second GKUT2 unlock factor.
 *
 * Creates a resident (rk) credential with the CTAP2 largeBlobKey extension,
 * obtains the 32-byte largeBlobKey, and wraps the 64-byte GELI key with
 * AES-256-CBC + HMAC-SHA256 under it. The wrapped blob set is written next to
 * the TPM2 blobs so the loader can release the same GELI key.
 *
 * Build: cc -O2 -o gkut2-fido2-provision gkut2-fido2-provision.c \
 *             -I/usr/local/include -L/usr/local/lib -lfido2 -lcrypto
 *
 * Usage: gkut2-fido2-provision -k geli_key.bin [-d /dev/uhid0] \
 *                               [-g /boot/efi/efi/freebsd/gkut2]
 */

#include <sys/stat.h>

#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <fido.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#define GELI_KEY_LEN 64
#define WRAP_KEY_LEN 32
#define RP_ID "vaultbsd.local"
#define USER_ID "gkut2"
#define USER_NAME "gkut2"

static void usage(void) {
    fprintf(stderr,
        "usage: gkut2-fido2-provision -k geli_key.bin [-d /dev/uhid0] "
        "[-g /boot/efi/efi/freebsd/gkut2]\n");
    exit(1);
}

static int write_file(const char *dir, const char *name,
                      const void *data, size_t len) {
    char path[512];
    snprintf(path, sizeof(path), "%s/fido2/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        warn("fopen %s", path);
        return -1;
    }
    if (fwrite(data, 1, len, f) != len || fclose(f) != 0) {
        warn("write %s", path);
        return -1;
    }
    return 0;
}

static int read_key(const char *path, unsigned char key[GELI_KEY_LEN]) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        warn("fopen %s", path);
        return -1;
    }
    size_t n = fread(key, 1, GELI_KEY_LEN, f);
    int extra = fgetc(f);
    fclose(f);
    if (n != GELI_KEY_LEN || extra != EOF) {
        warnx("%s must be exactly %d bytes", path, GELI_KEY_LEN);
        return -1;
    }
    return 0;
}

static int wrap_key(const unsigned char key[GELI_KEY_LEN],
                    const unsigned char wrap[WRAP_KEY_LEN],
                    const char *dir) {
    unsigned char iv[16], ct[GELI_KEY_LEN], tag[32];
    unsigned char mac_input[16 + GELI_KEY_LEN];
    EVP_CIPHER_CTX *ctx = NULL;
    int outl = 0, tmpl = 0, ok = -1;

    if (RAND_bytes(iv, sizeof(iv)) != 1) {
        warnx("RAND_bytes failed");
        return -1;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL ||
        EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, wrap, iv) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx, 0) != 1 ||
        EVP_EncryptUpdate(ctx, ct, &outl, key, GELI_KEY_LEN) != 1 ||
        EVP_EncryptFinal_ex(ctx, ct + outl, &tmpl) != 1 ||
        outl + tmpl != GELI_KEY_LEN) {
        warnx("AES-256-CBC encrypt failed");
        goto out;
    }

    memcpy(mac_input, iv, sizeof(iv));
    memcpy(mac_input + sizeof(iv), ct, sizeof(ct));
    if (HMAC(EVP_sha256(), wrap, WRAP_KEY_LEN, mac_input, sizeof(mac_input),
             tag, NULL) == NULL) {
        warnx("HMAC-SHA256 failed");
        goto out;
    }

    if (write_file(dir, "iv2", iv, sizeof(iv)) != 0 ||
        write_file(dir, "key.enc", ct, sizeof(ct)) != 0 ||
        write_file(dir, "key.mac", tag, sizeof(tag)) != 0)
        goto out;

    ok = 0;
out:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

int main(int argc, char **argv) {
    const char *keyfile = NULL, *device = "/dev/uhid0";
    const char *efidir = "/boot/efi/efi/freebsd/gkut2";
    unsigned char key[GELI_KEY_LEN];
    unsigned char *cred_id = NULL;
    size_t cred_id_len = 0;
    const unsigned char *wrap = NULL;
    size_t wrap_len = 0;
    fido_dev_t *dev = NULL;
    fido_cred_t *cred = NULL;
    fido_assert_t *assert = NULL;
    int ch, r;

    while ((ch = getopt(argc, argv, "d:g:k:")) != -1) {
        switch (ch) {
        case 'd': device = optarg; break;
        case 'g': efidir = optarg; break;
        case 'k': keyfile = optarg; break;
        default: usage();
        }
    }
    if (keyfile == NULL)
        usage();
    if (read_key(keyfile, key) != 0)
        return 1;

    fido_init(getenv("FIDO_DEBUG") != NULL ? FIDO_DEBUG : 0);

    char fido_dir[512];
    snprintf(fido_dir, sizeof(fido_dir), "%s/fido2", efidir);
    if (mkdir(fido_dir, 0755) != 0 && access(fido_dir, W_OK) != 0) {
        warn("mkdir %s", fido_dir);
        return 1;
    }

    dev = fido_dev_new();
    cred = fido_cred_new();
    assert = fido_assert_new();
    if (dev == NULL || cred == NULL || assert == NULL) {
        warnx("fido allocation failed");
        goto fail;
    }

    if ((r = fido_dev_open(dev, device)) != FIDO_OK) {
        warnx("fido_dev_open %s: %s", device, fido_strerr(r));
        goto fail;
    }

    /* libfido2 requires an explicit clientDataHash for both commands. */
    unsigned char cdh[32];
    if (RAND_bytes(cdh, sizeof(cdh)) != 1) {
        warnx("RAND_bytes failed");
        goto fail;
    }

    /* Resident credential so the authenticator can store the largeBlobKey
     * flag; the extension itself has no output at makeCredential time. */
    if ((r = fido_cred_set_type(cred, COSE_ES256)) != FIDO_OK ||
        (r = fido_cred_set_clientdata_hash(cred, cdh, sizeof(cdh))) != FIDO_OK ||
        (r = fido_cred_set_rp(cred, RP_ID, "VaultBSD GKUT2")) != FIDO_OK ||
        (r = fido_cred_set_user(cred, (const unsigned char *)USER_ID,
                                strlen(USER_ID), USER_NAME, "GKUT2", NULL)) != FIDO_OK ||
        (r = fido_cred_set_rk(cred, FIDO_OPT_TRUE)) != FIDO_OK ||
        (r = fido_cred_set_extensions(cred, FIDO_EXT_LARGEBLOB_KEY)) != FIDO_OK) {
        warnx("credential setup: %s", fido_strerr(r));
        goto fail;
    }
    printf("Touch your security key to create the unlock credential...\n");
    if ((r = fido_dev_make_cred(dev, cred, NULL)) != FIDO_OK) {
        warnx("make credential: %s", fido_strerr(r));
        goto fail;
    }

    cred_id_len = fido_cred_id_len(cred);
    if (cred_id_len == 0 ||
        (cred_id = malloc(cred_id_len)) == NULL) {
        warnx("no credential id");
        goto fail;
    }
    memcpy(cred_id, fido_cred_id_ptr(cred), cred_id_len);

    if ((r = fido_assert_set_rp(assert, RP_ID)) != FIDO_OK ||
        (r = fido_assert_set_clientdata_hash(assert, cdh, sizeof(cdh))) != FIDO_OK ||
        (r = fido_assert_allow_cred(assert, cred_id, cred_id_len)) != FIDO_OK ||
        (r = fido_assert_set_extensions(assert, FIDO_EXT_LARGEBLOB_KEY)) != FIDO_OK ||
        (r = fido_assert_set_up(assert, FIDO_OPT_TRUE)) != FIDO_OK) {
        warnx("assertion setup: %s", fido_strerr(r));
        goto fail;
    }
    printf("Touch your security key to read the wrap key...\n");
    if ((r = fido_dev_get_assert(dev, assert, NULL)) != FIDO_OK) {
        warnx("get assertion: %s", fido_strerr(r));
        goto fail;
    }

    wrap_len = fido_assert_largeblob_key_len(assert, 0);
    wrap = fido_assert_largeblob_key_ptr(assert, 0);
    if (wrap_len != WRAP_KEY_LEN || wrap == NULL) {
        warnx("authenticator returned no largeBlobKey (got %zu)", wrap_len);
        goto fail;
    }

    if (wrap_key(key, wrap, efidir) != 0 ||
        write_file(efidir, "cred_id", cred_id, cred_id_len) != 0 ||
        write_file(efidir, "rp_id", RP_ID, strlen(RP_ID)) != 0)
        goto fail;

    fido_dev_close(dev);
    fido_dev_free(&dev);
    fido_cred_free(&cred);
    fido_assert_free(&assert);
    free(cred_id);
    printf("FIDO2 unlock credential provisioned (%zu-byte credential id).\n",
           cred_id_len);
    return 0;

fail:
    if (dev != NULL) {
        fido_dev_close(dev);
        fido_dev_free(&dev);
    }
    fido_cred_free(&cred);
    fido_assert_free(&assert);
    free(cred_id);
    return 1;
}
