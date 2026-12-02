/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Provision a FIDO2 security key as a GKUT2 unlock factor.
 *
 * Supports CTAP2 hmac-secret (default; works with non-resident credentials
 * across virtually all FIDO2 tokens, with optional clientPin) as well as
 * CTAP2.1 largeBlobKey (-s largeblob). Derives domain-separated encryption
 * and MAC keys (hkdf-v1) to wrap the 64-byte GELI key/share with
 * AES-256-CBC + HMAC-SHA256.
 *
 * Build: cc -O2 -Wall -Wextra -Werror -o gkut2-fido2-provision \
 *             gkut2-fido2-provision.c -I/usr/local/include \
 *             -L/usr/local/lib -lfido2 -lcrypto
 *
 * Usage: gkut2-fido2-provision -k geli_key.bin [-d /dev/uhid0]
 *            [-g /boot/efi/efi/freebsd/gkut2] [-s hmac-secret|largeblob]
 *            [-p pin]
 */

#include <sys/stat.h>

#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include <fido.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#define GELI_KEY_LEN 64
#define WRAP_KEY_LEN 32
#define SALT2_LEN    32
#define RP_ID        "vaultbsd.local"
#define USER_ID      "gkut2"
#define USER_NAME    "gkut2"

static void usage(void) {
    fprintf(stderr,
        "usage: gkut2-fido2-provision -k geli_key.bin [-d device] "
        "[-g efidir] [-s hmac-secret|largeblob] [-p pin]\n");
    exit(1);
}

static int prompt_pin(char *buf, size_t sz) {
    struct termios oldt, newt;
    int tty = isatty(STDIN_FILENO);

    fprintf(stderr, "FIDO2 PIN: ");
    fflush(stderr);

    if (tty && tcgetattr(STDIN_FILENO, &oldt) == 0) {
        newt = oldt;
        newt.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    }

    if (fgets(buf, (int)sz, stdin) == NULL) {
        if (tty) {
            tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
            fputc('\n', stderr);
        }
        return -1;
    }

    if (tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
        fputc('\n', stderr);
    }

    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
        buf[--len] = '\0';
    return (len > 0) ? 0 : -1;
}

static int auto_discover_device(char *out, size_t out_sz) {
    fido_dev_info_t *devlist = fido_dev_info_new(16);
    size_t ndevs = 0;

    if (devlist == NULL)
        return -1;

    if (fido_dev_info_manifest(devlist, 16, &ndevs) != FIDO_OK || ndevs == 0) {
        fido_dev_info_free(&devlist, 16);
        return -1;
    }

    const fido_dev_info_t *di = fido_dev_info_ptr(devlist, 0);
    const char *path = fido_dev_info_path(di);
    if (path == NULL || snprintf(out, out_sz, "%s", path) >= (int)out_sz) {
        fido_dev_info_free(&devlist, 16);
        return -1;
    }

    fprintf(stderr, "Auto-discovered FIDO2 device: %s (%s %s)\n",
            out,
            fido_dev_info_manufacturer_string(di) ?: "",
            fido_dev_info_product_string(di) ?: "");
    fido_dev_info_free(&devlist, 16);
    return 0;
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
    unsigned char k_enc[32], k_mac[32];
    unsigned char mac_input[16 + GELI_KEY_LEN];
    EVP_CIPHER_CTX *ctx = NULL;
    int outl = 0, tmpl = 0, ok = -1;

    if (HMAC(EVP_sha256(), wrap, WRAP_KEY_LEN,
             (const unsigned char *)"gkut2-fido2-enc-v1", 18, k_enc, NULL) == NULL ||
        HMAC(EVP_sha256(), wrap, WRAP_KEY_LEN,
             (const unsigned char *)"gkut2-fido2-mac-v1", 18, k_mac, NULL) == NULL) {
        warnx("HMAC key derivation failed");
        goto out;
    }

    if (RAND_bytes(iv, sizeof(iv)) != 1) {
        warnx("RAND_bytes failed");
        goto out;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL ||
        EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, k_enc, iv) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx, 0) != 1 ||
        EVP_EncryptUpdate(ctx, ct, &outl, key, GELI_KEY_LEN) != 1 ||
        EVP_EncryptFinal_ex(ctx, ct + outl, &tmpl) != 1 ||
        outl + tmpl != GELI_KEY_LEN) {
        warnx("AES-256-CBC encrypt failed");
        goto out;
    }

    memcpy(mac_input, iv, sizeof(iv));
    memcpy(mac_input + sizeof(iv), ct, sizeof(ct));
    if (HMAC(EVP_sha256(), k_mac, sizeof(k_mac), mac_input, sizeof(mac_input),
             tag, NULL) == NULL) {
        warnx("HMAC-SHA256 failed");
        goto out;
    }

    if (write_file(dir, "iv2", iv, sizeof(iv)) != 0 ||
        write_file(dir, "key.enc", ct, sizeof(ct)) != 0 ||
        write_file(dir, "key.mac", tag, sizeof(tag)) != 0 ||
        write_file(dir, "kdf", "hkdf-v1", 7) != 0)
        goto out;

    ok = 0;
out:
    OPENSSL_cleanse(k_enc, sizeof(k_enc));
    OPENSSL_cleanse(k_mac, sizeof(k_mac));
    OPENSSL_cleanse(mac_input, sizeof(mac_input));
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

int main(int argc, char **argv) {
    const char *keyfile = NULL, *device = NULL;
    const char *efidir = "/boot/efi/efi/freebsd/gkut2";
    const char *scheme = "hmac-secret";
    const char *pin_arg = NULL;
    char discovered[256];
    char pin_buf[128];
    const char *pin = NULL;
    unsigned char key[GELI_KEY_LEN];
    unsigned char salt2[SALT2_LEN];
    unsigned char *cred_id = NULL;
    size_t cred_id_len = 0;
    const unsigned char *wrap = NULL;
    size_t wrap_len = 0;
    fido_dev_t *dev = NULL;
    fido_cred_t *cred = NULL;
    fido_assert_t *assert = NULL;
    int use_hmac_secret = 1;
    int ch, r, exit_code = 1;

    memset(key, 0, sizeof(key));
    memset(salt2, 0, sizeof(salt2));
    memset(pin_buf, 0, sizeof(pin_buf));

    while ((ch = getopt(argc, argv, "d:g:k:p:s:")) != -1) {
        switch (ch) {
        case 'd': device = optarg; break;
        case 'g': efidir = optarg; break;
        case 'k': keyfile = optarg; break;
        case 'p': pin_arg = optarg; break;
        case 's': scheme = optarg; break;
        default: usage();
        }
    }
    if (keyfile == NULL)
        usage();

    if (strcmp(scheme, "hmac-secret") == 0) {
        use_hmac_secret = 1;
    } else if (strcmp(scheme, "largeblob") == 0) {
        use_hmac_secret = 0;
    } else {
        warnx("unknown scheme '%s' (expected hmac-secret or largeblob)", scheme);
        return 1;
    }

    if (read_key(keyfile, key) != 0)
        goto fail;

    fido_init(getenv("FIDO_DEBUG") != NULL ? FIDO_DEBUG : 0);

    if (device == NULL) {
        if (auto_discover_device(discovered, sizeof(discovered)) != 0) {
            warnx("no FIDO2 device found (pass -d explicitly if needed)");
            goto fail;
        }
        device = discovered;
    }

    char fido_dir[512];
    snprintf(fido_dir, sizeof(fido_dir), "%s/fido2", efidir);
    if (mkdir(fido_dir, 0755) != 0 && access(fido_dir, W_OK) != 0) {
        warn("mkdir %s", fido_dir);
        goto fail;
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

    if (pin_arg != NULL && pin_arg[0] != '\0') {
        pin = pin_arg;
    } else if (fido_dev_has_pin(dev)) {
        if (prompt_pin(pin_buf, sizeof(pin_buf)) != 0) {
            warnx("PIN required by authenticator");
            goto fail;
        }
        pin = pin_buf;
    }

    unsigned char cdh[32];
    if (RAND_bytes(cdh, sizeof(cdh)) != 1) {
        warnx("RAND_bytes failed");
        goto fail;
    }

    if ((r = fido_cred_set_type(cred, COSE_ES256)) != FIDO_OK ||
        (r = fido_cred_set_clientdata_hash(cred, cdh, sizeof(cdh))) != FIDO_OK ||
        (r = fido_cred_set_rp(cred, RP_ID, "VaultBSD GKUT2")) != FIDO_OK ||
        (r = fido_cred_set_user(cred, (const unsigned char *)USER_ID,
                                strlen(USER_ID), USER_NAME, "GKUT2", NULL)) != FIDO_OK ||
        (r = fido_cred_set_rk(cred, use_hmac_secret ? FIDO_OPT_FALSE : FIDO_OPT_TRUE)) != FIDO_OK ||
        (r = fido_cred_set_extensions(cred,
            use_hmac_secret ? FIDO_EXT_HMAC_SECRET : FIDO_EXT_LARGEBLOB_KEY)) != FIDO_OK) {
        warnx("credential setup: %s", fido_strerr(r));
        goto fail;
    }

    printf("Touch your security key to create the unlock credential...\n");
    if ((r = fido_dev_make_cred(dev, cred, pin)) != FIDO_OK) {
        warnx("make credential: %s", fido_strerr(r));
        goto fail;
    }

    cred_id_len = fido_cred_id_len(cred);
    if (cred_id_len == 0 || (cred_id = malloc(cred_id_len)) == NULL) {
        warnx("no credential id");
        goto fail;
    }
    memcpy(cred_id, fido_cred_id_ptr(cred), cred_id_len);

    if ((r = fido_assert_set_rp(assert, RP_ID)) != FIDO_OK ||
        (r = fido_assert_set_clientdata_hash(assert, cdh, sizeof(cdh))) != FIDO_OK ||
        (r = fido_assert_allow_cred(assert, cred_id, cred_id_len)) != FIDO_OK ||
        (r = fido_assert_set_extensions(assert,
            use_hmac_secret ? FIDO_EXT_HMAC_SECRET : FIDO_EXT_LARGEBLOB_KEY)) != FIDO_OK ||
        (r = fido_assert_set_up(assert, FIDO_OPT_TRUE)) != FIDO_OK) {
        warnx("assertion setup: %s", fido_strerr(r));
        goto fail;
    }

    if (use_hmac_secret) {
        if (RAND_bytes(salt2, sizeof(salt2)) != 1) {
            warnx("RAND_bytes failed");
            goto fail;
        }
        if ((r = fido_assert_set_hmac_salt(assert, salt2, sizeof(salt2))) != FIDO_OK) {
            warnx("set hmac salt: %s", fido_strerr(r));
            goto fail;
        }
    }

    printf("Touch your security key to derive the wrap key...\n");
    if ((r = fido_dev_get_assert(dev, assert, pin)) != FIDO_OK) {
        warnx("get assertion: %s", fido_strerr(r));
        goto fail;
    }

    if (use_hmac_secret) {
        wrap_len = fido_assert_hmac_secret_len(assert, 0);
        wrap = fido_assert_hmac_secret_ptr(assert, 0);
    } else {
        wrap_len = fido_assert_largeblob_key_len(assert, 0);
        wrap = fido_assert_largeblob_key_ptr(assert, 0);
    }
    if (wrap_len != WRAP_KEY_LEN || wrap == NULL) {
        warnx("authenticator returned no %s secret (got %zu)", scheme, wrap_len);
        goto fail;
    }

    if (wrap_key(key, wrap, efidir) != 0 ||
        write_file(efidir, "cred_id", cred_id, cred_id_len) != 0 ||
        write_file(efidir, "rp_id", RP_ID, strlen(RP_ID)) != 0 ||
        write_file(efidir, "scheme", scheme, strlen(scheme)) != 0)
        goto fail;

    if (use_hmac_secret) {
        if (write_file(efidir, "salt2", salt2, sizeof(salt2)) != 0)
            goto fail;
    } else {
        char stale[512];
        snprintf(stale, sizeof(stale), "%s/fido2/salt2", efidir);
        unlink(stale);
    }

    printf("FIDO2 unlock credential provisioned (%s, %zu-byte credential id).\n",
           scheme, cred_id_len);
    exit_code = 0;

fail:
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(salt2, sizeof(salt2));
    OPENSSL_cleanse(pin_buf, sizeof(pin_buf));
    if (dev != NULL) {
        fido_dev_close(dev);
        fido_dev_free(&dev);
    }
    fido_cred_free(&cred);
    fido_assert_free(&assert);
    free(cred_id);
    return exit_code;
}
