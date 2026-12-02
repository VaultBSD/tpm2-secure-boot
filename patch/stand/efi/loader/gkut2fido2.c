#include "gkut2fido2.h"
#include "gkut2hid.h"
#include "gkut2cbor.h"
#include "gkut2fs.h"
#include "gkut2util.h"

#include <stdio.h>
#include <string.h>
#include <crypto/sha2/sha256.h>
#include <opencrypto/cryptodev.h>
#include "geliboot_internal.h"

#define FIDO2_DIR "/efi/freebsd/gkut2/fido2/"

/* The wrap key is the credential's CTAP2 largeBlobKey extension output: a
 * deterministic 32-byte secret stored on the authenticator. Unlike hmac-secret
 * it needs no ECDH key agreement, which keeps the loader free of P-256 math. */

typedef struct { UINT8 b[1024]; UINTN len; } FIDO2_CREDID;
typedef struct { UINT8 b[256];  UINTN len; } FIDO2_RPID;

static EFI_STATUS read_blob(const char *name, UINT8 *buf, UINTN max, UINTN *len) {
    char path[128];
    snprintf(path, sizeof(path), "%s%s", FIDO2_DIR, name);
    UINT64 sz = max;
    EFI_STATUS st = gkut2_efi_read_file(path, &sz, buf, 0);
    if (EFI_ERROR(st))
        return st;
    *len = (UINTN)sz;
    return EFI_SUCCESS;
}

/* HMAC-SHA256 (key <= 64 bytes). */
static void hmac_sha256(const UINT8 *key, UINTN keylen,
                        const UINT8 *msg, UINTN msglen, UINT8 out[32]) {
    UINT8 k[64] = {0};
    if (keylen > 64) {
        SHA256_CTX c;
        SHA256_Init(&c);
        SHA256_Update(&c, key, keylen);
        SHA256_Final(k, &c);
    } else {
        memcpy(k, key, keylen);
    }
    UINT8 ipad[64], opad[64], inner[32];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    SHA256_CTX c;
    SHA256_Init(&c);
    SHA256_Update(&c, ipad, 64);
    SHA256_Update(&c, msg, msglen);
    SHA256_Final(inner, &c);
    SHA256_Init(&c);
    SHA256_Update(&c, opad, 64);
    SHA256_Update(&c, inner, 32);
    SHA256_Final(out, &c);
    explicit_bzero(k, sizeof(k));
    explicit_bzero(inner, sizeof(inner));
}

EFI_STATUS gkut2_fido2_unlock(GKUT2_STATE *state) {
    FIDO2_CREDID cred_id;
    FIDO2_RPID rp_id;
    UINT8 iv2[16], key_enc[64], key_mac[32];
    UINTN cred_len, rp_len, iv2_len, enc_len, mac_len;
    EFI_STATUS st;

    st = gkut2_efi_open_volume();
    if (EFI_ERROR(st))
        return st;

    /* Shared GELI salt (same as TPM2 factor) for the kernel marker. */
    UINT64 sz = sizeof(state->salt.buffer);
    st = gkut2_efi_read_file("/efi/freebsd/gkut2/salt", &sz, state->salt.buffer, 0);
    state->salt.size = (UINT8)sz;
    if (EFI_ERROR(st))
        goto out;

    st = read_blob("cred_id", cred_id.b, sizeof(cred_id.b), &cred_len);
    if (EFI_ERROR(st)) goto out;
    if (cred_len == 0 || cred_len > sizeof(cred_id.b)) { st = EFI_INVALID_PARAMETER; goto out; }

    st = read_blob("rp_id", rp_id.b, sizeof(rp_id.b) - 1, &rp_len);
    if (EFI_ERROR(st)) goto out;
    rp_id.b[rp_len] = 0;

    st = read_blob("iv2", iv2, sizeof(iv2), &iv2_len);
    if (EFI_ERROR(st)) goto out;
    st = read_blob("key.enc", key_enc, sizeof(key_enc), &enc_len);
    if (EFI_ERROR(st)) goto out;
    st = read_blob("key.mac", key_mac, sizeof(key_mac), &mac_len);
    if (EFI_ERROR(st)) goto out;
    gkut2_efi_close_volume();

    if (iv2_len != 16 || enc_len != 64 || mac_len != 32) {
        printf("FIDO2: malformed blob set\n");
        return EFI_INVALID_PARAMETER;
    }

    GKUT2_HID hid = {0};
    st = gkut2_hid_find(&hid);
    if (EFI_ERROR(st)) {
        printf("FIDO2: no security key found\n");
        return st;
    }
    st = gkut2_hid_init(&hid);
    if (EFI_ERROR(st)) {
        printf("FIDO2: key init failed\n");
        return st;
    }

    printf("FIDO2: touch your security key to unlock...\n");

    /* authenticatorGetAssertion (0x02): rpId, clientDataHash, allowList,
     * extensions{"largeBlobKey": true}, options{"up": true}. */
    UINT8 req[1400];
    UINTN p = 0;
    req[p++] = 0x02;
    UINT8 cdh[32] = {0};
    cbor_put_map(req, &p, 5);
    cbor_put_uint(req, &p, 0x01); cbor_put_text(req, &p, (char *)rp_id.b);
    cbor_put_uint(req, &p, 0x02); cbor_put_bytes(req, &p, cdh, 32);
    cbor_put_uint(req, &p, 0x03); cbor_put_array(req, &p, 1);
    cbor_put_map(req, &p, 2);
    cbor_put_text(req, &p, "type"); cbor_put_text(req, &p, "public-key");
    cbor_put_text(req, &p, "id");   cbor_put_bytes(req, &p, cred_id.b, cred_len);
    cbor_put_uint(req, &p, 0x04); cbor_put_map(req, &p, 1);
    cbor_put_text(req, &p, "largeBlobKey"); cbor_put_true(req, &p);
    cbor_put_uint(req, &p, 0x05); cbor_put_map(req, &p, 1);
    cbor_put_text(req, &p, "up"); cbor_put_true(req, &p);

    UINT8 resp[2048];
    UINTN rlen = 0;
    st = gkut2_hid_xfer(&hid, CTAP_CMD_CBOR, req, p, resp, sizeof(resp), &rlen);
    if (EFI_ERROR(st)) {
        printf("FIDO2: key transfer failed (no touch?)\n");
        return st;
    }
    if (rlen < 2 || resp[0] != 0x00) {
        printf("FIDO2: key returned error 0x%02x\n", rlen ? resp[0] : 0);
        return EFI_DEVICE_ERROR;
    }

    /* Response key 0x07 -> 32-byte largeBlobKey (our wrap key). */
    UINT8 shared[64];
    UINTN shared_len = 0;
    CBOR c;
    cbor_init(&c, resp + 1, rlen - 1);
    if (!cbor_map_find_uint(&c, 0x07) ||
        EFI_ERROR(cbor_get_bytes(&c, shared, sizeof(shared), &shared_len)) ||
        shared_len != 32) {
        printf("FIDO2: no largeBlobKey output (wrong credential?)\n");
        return EFI_NOT_FOUND;
    }

    /* Encrypt-then-MAC: key.mac == HMAC-SHA256(shared, iv2 || key.enc). */
    UINT8 macmsg[16 + 64], mac[32];
    memcpy(macmsg, iv2, 16);
    memcpy(macmsg + 16, key_enc, 64);
    hmac_sha256(shared, shared_len, macmsg, sizeof(macmsg), mac);
    if (memcmp(mac, key_mac, 32) != 0) {
        printf("FIDO2: key integrity check failed\n");
        explicit_bzero(shared, sizeof(shared));
        return EFI_DEVICE_ERROR;
    }

    /* AES-256-CBC decrypt key.enc -> geli_key (64 bytes). */
    UINT8 plain[64];
    memcpy(plain, key_enc, 64);
    if (geliboot_crypt(CRYPTO_AES_CBC, GELI_DECRYPT, plain, 64,
                       shared, 256, iv2) != 0) {
        printf("FIDO2: decrypt failed\n");
        explicit_bzero(shared, sizeof(shared));
        return EFI_DEVICE_ERROR;
    }
    memcpy(state->geli_key.buffer, plain, 64);
    state->geli_key.size = 64;
    explicit_bzero(shared, sizeof(shared));
    explicit_bzero(plain, sizeof(plain));
    printf("FIDO2: key released\n");
    return EFI_SUCCESS;

out:
    gkut2_efi_close_volume();
    return st;
}

void gkut2_recovery_banner(void) {
    printf("\n");
    printf("  ============================================================\n");
    printf("   Automatic disk unlock is unavailable.\n");
    printf("   (TPM2 policy did not match, or no FIDO2 key was present.)\n");
    printf("\n");
    printf("   Enter your RECOVERY PASSPHRASE at the prompt below to\n");
    printf("   unlock the disk. This is the passphrase you set when you\n");
    printf("   encrypted the disk (kept as a recovery key slot).\n");
    printf("  ============================================================\n");
    printf("\n");
}
