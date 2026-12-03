#ifdef _STANDALONE
#include <sys/param.h>
#endif

#include "gkut2fido2.h"
#include "gkut2hid.h"
#include "gkut2cbor.h"
#include "gkut2fs.h"
#include "gkut2util.h"
#include "gkut2crypto.h"

#include <stdio.h>
#include <string.h>
#include <crypto/sha2/sha256.h>
#include <opencrypto/cryptodev.h>
#include "geliboot_internal.h"

#define FIDO2_DIR "/efi/freebsd/gkut2/fido2/"

extern void pwgets(char *buf, int n, int hide);

typedef struct { UINT8 b[1024]; UINTN len; } FIDO2_CREDID;
typedef struct { UINT8 b[256];  UINTN len; } FIDO2_RPID;

typedef struct {
    FIDO2_CREDID cred_id;
    FIDO2_RPID rp_id;
    UINT8 iv2[16];
    UINT8 key_enc[64];
    UINT8 key_mac[32];
    UINT8 salt2[32];
    int use_hmac_secret;
    int use_kdf_v1;
} FIDO2_BLOBS;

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

static void trim_ascii(UINT8 *buf, UINTN *len) {
    while (*len > 0 && (buf[*len - 1] == '\n' || buf[*len - 1] == '\r' ||
                        buf[*len - 1] == ' ' || buf[*len - 1] == '\t')) {
        (*len)--;
    }
    buf[*len] = 0;
}

static void sha256_buf(const UINT8 *in, UINTN len, UINT8 out[32]) {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    if (len > 0)
        SHA256_Update(&ctx, in, len);
    SHA256_Final(out, &ctx);
    explicit_bzero(&ctx, sizeof(ctx));
}

static void encode_cose_p256(CBOR_ENC *e, const UINT8 x[32], const UINT8 y[32]) {
    cbor_put_map(e, 5);
    cbor_put_uint(e, 1);  cbor_put_uint(e, 2);      /* kty: EC2 */
    cbor_put_uint(e, 3);  cbor_put_nint(e, 24);     /* alg: -25 (ECDH-ES+HKDF-256) */
    cbor_put_nint(e, 0);  cbor_put_uint(e, 1);      /* crv (-1): P-256 */
    cbor_put_nint(e, 1);  cbor_put_bytes(e, x, 32); /* x (-2) */
    cbor_put_nint(e, 2);  cbor_put_bytes(e, y, 32); /* y (-3) */
}

/* CTAP2 pinUvAuthProtocol 1 & 2 symmetric helpers. */
static EFI_STATUS ctap_aes_encrypt(int proto, const UINT8 aes_key[32],
                                   const UINT8 *pt, UINTN pt_len,
                                   UINT8 *out, UINTN *out_len) {
    UINT8 iv[16];
    EFI_STATUS st;

    if (pt_len == 0 || (pt_len % 16) != 0)
        return EFI_INVALID_PARAMETER;

    if (proto == 2) {
        st = gkut2_random_bytes(iv, sizeof(iv));
        if (EFI_ERROR(st))
            return st;
        memcpy(out, iv, 16);
        memcpy(out + 16, pt, pt_len);
        if (geliboot_crypt(CRYPTO_AES_CBC, GELI_ENCRYPT, out + 16, pt_len,
                           aes_key, 256, iv) != 0) {
            explicit_bzero(iv, sizeof(iv));
            return EFI_DEVICE_ERROR;
        }
        *out_len = 16 + pt_len;
    } else {
        memset(iv, 0, sizeof(iv));
        memcpy(out, pt, pt_len);
        if (geliboot_crypt(CRYPTO_AES_CBC, GELI_ENCRYPT, out, pt_len,
                           aes_key, 256, iv) != 0) {
            return EFI_DEVICE_ERROR;
        }
        *out_len = pt_len;
    }
    explicit_bzero(iv, sizeof(iv));
    return EFI_SUCCESS;
}

static EFI_STATUS ctap_aes_decrypt(int proto, const UINT8 aes_key[32],
                                   const UINT8 *in, UINTN in_len,
                                   UINT8 *out, UINTN *out_len) {
    UINT8 iv[16];

    if (proto == 2) {
        if (in_len < 32 || ((in_len - 16) % 16) != 0)
            return EFI_INVALID_PARAMETER;
        memcpy(iv, in, 16);
        *out_len = in_len - 16;
        memcpy(out, in + 16, *out_len);
    } else {
        if (in_len < 16 || (in_len % 16) != 0)
            return EFI_INVALID_PARAMETER;
        memset(iv, 0, sizeof(iv));
        *out_len = in_len;
        memcpy(out, in, *out_len);
    }

    if (geliboot_crypt(CRYPTO_AES_CBC, GELI_DECRYPT, out, *out_len,
                       aes_key, 256, iv) != 0) {
        explicit_bzero(iv, sizeof(iv));
        explicit_bzero(out, *out_len);
        return EFI_DEVICE_ERROR;
    }
    explicit_bzero(iv, sizeof(iv));
    return EFI_SUCCESS;
}

static void ctap_auth(int proto, const UINT8 *key, UINTN key_len,
                      const UINT8 *msg, UINTN msg_len,
                      UINT8 *out, UINTN *out_len) {
    UINT8 full[32];
    gkut2_hmac_sha256(key, key_len, msg, msg_len, full);
    *out_len = (proto == 2) ? 32 : 16;
    memcpy(out, full, *out_len);
    explicit_bzero(full, sizeof(full));
}

static EFI_STATUS ctap_get_info(GKUT2_HID *hid, int *pin_proto, int *has_pin) {
    UINT8 req[1] = { 0x04 };
    UINT8 resp[1024];
    UINTN rlen = 0;

    *pin_proto = 1;
    *has_pin = 0;

    EFI_STATUS st = gkut2_hid_xfer(hid, CTAP_CMD_CBOR, req, sizeof(req),
                                   resp, sizeof(resp), &rlen);
    if (EFI_ERROR(st) || rlen < 2 || resp[0] != 0x00)
        return EFI_DEVICE_ERROR;

    CBOR c;
    cbor_init(&c, resp + 1, rlen - 1);
    if (cbor_map_find_uint(&c, 0x06)) {
        UINTN saved = c.pos;
        if (cbor_array_has_uint(&c, 2)) {
            *pin_proto = 2;
        } else {
            c.pos = saved;
            c.error = 0;
            if (cbor_array_has_uint(&c, 1))
                *pin_proto = 1;
        }
    }

    cbor_init(&c, resp + 1, rlen - 1);
    if (cbor_map_find_uint(&c, 0x04)) {
        if (cbor_map_find_text(&c, "clientPin")) {
            int val = 0;
            if (!EFI_ERROR(cbor_get_bool(&c, &val)))
                *has_pin = val;
        }
    }
    explicit_bzero(resp, sizeof(resp));
    return EFI_SUCCESS;
}

static EFI_STATUS ctap_key_agreement(GKUT2_HID *hid, int pin_proto,
                                     UINT8 qe_x[32], UINT8 qe_y[32],
                                     UINT8 hmac_key[32], UINT8 aes_key[32]) {
    UINT8 req[64], resp[512];
    UINTN rlen = 0;
    CBOR_ENC e;

    req[0] = 0x06; /* authenticatorClientPIN */
    cbor_enc_init(&e, req + 1, sizeof(req) - 1);
    cbor_put_map(&e, 2);
    cbor_put_uint(&e, 0x01); cbor_put_uint(&e, (UINT64)pin_proto);
    cbor_put_uint(&e, 0x02); cbor_put_uint(&e, 0x02); /* getKeyAgreement */
    if (e.error)
        return EFI_BUFFER_TOO_SMALL;

    EFI_STATUS st = gkut2_hid_xfer(hid, CTAP_CMD_CBOR, req, 1 + e.pos,
                                   resp, sizeof(resp), &rlen);
    if (EFI_ERROR(st) || rlen < 2 || resp[0] != 0x00)
        return EFI_DEVICE_ERROR;

    UINT8 peer_x[32], peer_y[32];
    UINTN xlen = 0, ylen = 0;
    CBOR c;
    cbor_init(&c, resp + 1, rlen - 1);
    if (!cbor_map_find_uint(&c, 0x01)) {
        explicit_bzero(resp, sizeof(resp));
        return EFI_DEVICE_ERROR;
    }
    UINTN ka_pos = c.pos;
    if (!cbor_map_find_nint(&c, 1) ||
        EFI_ERROR(cbor_get_bytes(&c, peer_x, sizeof(peer_x), &xlen)) ||
        xlen != 32) {
        explicit_bzero(resp, sizeof(resp));
        return EFI_DEVICE_ERROR;
    }
    c.pos = ka_pos;
    c.error = 0;
    if (!cbor_map_find_nint(&c, 2) ||
        EFI_ERROR(cbor_get_bytes(&c, peer_y, sizeof(peer_y), &ylen)) ||
        ylen != 32) {
        explicit_bzero(resp, sizeof(resp));
        return EFI_DEVICE_ERROR;
    }
    explicit_bzero(resp, sizeof(resp));

    UINT8 d_e[32], z_x[32];
    st = gkut2_p256_keygen(d_e, qe_x, qe_y);
    if (!EFI_ERROR(st))
        st = gkut2_p256_ecdh(d_e, peer_x, peer_y, z_x);
    if (!EFI_ERROR(st)) {
        if (pin_proto == 2) {
            gkut2_hkdf_sha256(NULL, 0, z_x, sizeof(z_x),
                              (const UINT8 *)"CTAP2 HMAC key", 14, hmac_key, 32);
            gkut2_hkdf_sha256(NULL, 0, z_x, sizeof(z_x),
                              (const UINT8 *)"CTAP2 AES key", 13, aes_key, 32);
        } else {
            sha256_buf(z_x, sizeof(z_x), hmac_key);
            memcpy(aes_key, hmac_key, 32);
        }
    }

    explicit_bzero(d_e, sizeof(d_e));
    explicit_bzero(z_x, sizeof(z_x));
    explicit_bzero(peer_x, sizeof(peer_x));
    explicit_bzero(peer_y, sizeof(peer_y));
    return st;
}

static EFI_STATUS ctap_get_pin_token(GKUT2_HID *hid, int pin_proto,
                                     const UINT8 qe_x[32], const UINT8 qe_y[32],
                                     const UINT8 aes_key[32], const char *rp_id,
                                     UINT8 pin_tok[64], UINTN *pin_tok_len,
                                     UINT8 *ctap_err) {
    char pin[128];
    UINT8 pin_digest[32];
    UINT8 pin_hash_enc[32];
    UINTN pin_hash_enc_len = 0;
    UINT8 req[512], resp[512];
    UINTN rlen = 0;

    *ctap_err = 0;
    memset(pin, 0, sizeof(pin));
    printf("FIDO2 PIN: ");
    pwgets(pin, sizeof(pin), 0);
    if (pin[0] == '\0') {
        explicit_bzero(pin, sizeof(pin));
        return EFI_ABORTED;
    }

    sha256_buf((const UINT8 *)pin, strlen(pin), pin_digest);
    explicit_bzero(pin, sizeof(pin));

    EFI_STATUS st = ctap_aes_encrypt(pin_proto, aes_key, pin_digest, 16,
                                     pin_hash_enc, &pin_hash_enc_len);
    explicit_bzero(pin_digest, sizeof(pin_digest));
    if (EFI_ERROR(st))
        return st;

    /* Try CTAP 2.1 getPinUvAuthTokenUsingPinWithPermissions (0x09) first,
     * falling back to CTAP 2.0 getPinToken (0x05) if unsupported. */
    UINT8 subcmds[2] = { 0x09, 0x05 };
    for (int s = 0; s < 2; s++) {
        CBOR_ENC e;
        req[0] = 0x06;
        cbor_enc_init(&e, req + 1, sizeof(req) - 1);
        cbor_put_map(&e, (subcmds[s] == 0x09) ? 6 : 4);
        cbor_put_uint(&e, 0x01); cbor_put_uint(&e, (UINT64)pin_proto);
        cbor_put_uint(&e, 0x02); cbor_put_uint(&e, subcmds[s]);
        cbor_put_uint(&e, 0x03); encode_cose_p256(&e, qe_x, qe_y);
        cbor_put_uint(&e, 0x06); cbor_put_bytes(&e, pin_hash_enc, pin_hash_enc_len);
        if (subcmds[s] == 0x09) {
            cbor_put_uint(&e, 0x09); cbor_put_uint(&e, 0x02); /* ga permission */
            cbor_put_uint(&e, 0x0A); cbor_put_text(&e, rp_id);
        }
        if (e.error) {
            explicit_bzero(pin_hash_enc, sizeof(pin_hash_enc));
            return EFI_BUFFER_TOO_SMALL;
        }

        st = gkut2_hid_xfer(hid, CTAP_CMD_CBOR, req, 1 + e.pos,
                            resp, sizeof(resp), &rlen);
        explicit_bzero(req, sizeof(req));
        if (EFI_ERROR(st) || rlen < 1) {
            explicit_bzero(pin_hash_enc, sizeof(pin_hash_enc));
            explicit_bzero(resp, sizeof(resp));
            return EFI_DEVICE_ERROR;
        }
        if (resp[0] == 0x00 && rlen >= 2) {
            UINT8 enc_tok[64];
            UINTN enc_tok_len = 0;
            CBOR c;
            cbor_init(&c, resp + 1, rlen - 1);
            if (!cbor_map_find_uint(&c, 0x02) ||
                EFI_ERROR(cbor_get_bytes(&c, enc_tok, sizeof(enc_tok), &enc_tok_len))) {
                explicit_bzero(resp, sizeof(resp));
                explicit_bzero(pin_hash_enc, sizeof(pin_hash_enc));
                return EFI_DEVICE_ERROR;
            }
            explicit_bzero(resp, sizeof(resp));
            explicit_bzero(pin_hash_enc, sizeof(pin_hash_enc));
            st = ctap_aes_decrypt(pin_proto, aes_key, enc_tok, enc_tok_len,
                                  pin_tok, pin_tok_len);
            explicit_bzero(enc_tok, sizeof(enc_tok));
            return st;
        }
        *ctap_err = resp[0];
        explicit_bzero(resp, sizeof(resp));
        if (subcmds[s] == 0x09 &&
            (*ctap_err == 0x01 || *ctap_err == 0x27 || *ctap_err == 0x2F)) {
            continue;
        }
        break;
    }

    explicit_bzero(pin_hash_enc, sizeof(pin_hash_enc));
    return EFI_ACCESS_DENIED;
}

static EFI_STATUS extract_hmac_secret_from_authdata(const UINT8 *ad, UINTN ad_len,
                                                    int pin_proto,
                                                    const UINT8 aes_key[32],
                                                    UINT8 shared[32]) {
    if (ad_len <= 37 || (ad[32] & 0x80) == 0) {
        return EFI_NOT_FOUND;
    }
    UINTN off = 37;
    if (ad[32] & 0x40) { /* AT bit: skip attestedCredentialData */
        if (off + 18 > ad_len)
            return EFI_DEVICE_ERROR;
        UINTN cid_len = ((UINTN)ad[off + 16] << 8) | ad[off + 17];
        off += 18;
        if (cid_len > ad_len - off)
            return EFI_DEVICE_ERROR;
        off += cid_len;
        CBOR ac;
        cbor_init(&ac, ad + off, ad_len - off);
        cbor_skip(&ac);
        if (ac.error)
            return EFI_DEVICE_ERROR;
        off += ac.pos;
    }
    if (off >= ad_len)
        return EFI_NOT_FOUND;

    CBOR ext;
    UINT8 enc_out[64];
    UINTN enc_out_len = 0;
    cbor_init(&ext, ad + off, ad_len - off);
    if (!cbor_map_find_text(&ext, "hmac-secret") ||
        EFI_ERROR(cbor_get_bytes(&ext, enc_out, sizeof(enc_out), &enc_out_len))) {
        explicit_bzero(enc_out, sizeof(enc_out));
        return EFI_NOT_FOUND;
    }

    UINT8 dec[64];
    UINTN dec_len = 0;
    EFI_STATUS st = ctap_aes_decrypt(pin_proto, aes_key, enc_out, enc_out_len,
                                     dec, &dec_len);
    explicit_bzero(enc_out, sizeof(enc_out));
    if (!EFI_ERROR(st)) {
        if (dec_len < 32) {
            st = EFI_DEVICE_ERROR;
        } else {
            memcpy(shared, dec, 32);
        }
    }
    explicit_bzero(dec, sizeof(dec));
    return st;
}

static EFI_STATUS load_blobs(GKUT2_STATE *state, FIDO2_BLOBS *b) {
    EFI_STATUS st;
    UINTN len = 0;
    UINT8 tmp[32];

    memset(b, 0, sizeof(*b));
    st = gkut2_efi_open_volume();
    if (EFI_ERROR(st))
        return st;

    /* Shared GELI salt (same as TPM2 factor) for the kernel marker. */
    UINT64 sz = sizeof(state->salt.buffer);
    st = gkut2_efi_read_file("/efi/freebsd/gkut2/salt", &sz, state->salt.buffer, 0);
    if (EFI_ERROR(st))
        goto out;
    state->salt.size = (UINT8)sz;

    st = read_blob("cred_id", b->cred_id.b, sizeof(b->cred_id.b), &b->cred_id.len);
    if (EFI_ERROR(st))
        goto out;
    if (b->cred_id.len == 0 || b->cred_id.len > sizeof(b->cred_id.b)) {
        st = EFI_INVALID_PARAMETER;
        goto out;
    }

    st = read_blob("rp_id", b->rp_id.b, sizeof(b->rp_id.b) - 1, &b->rp_id.len);
    if (EFI_ERROR(st))
        goto out;
    trim_ascii(b->rp_id.b, &b->rp_id.len);

    UINTN iv2_len = 0, enc_len = 0, mac_len = 0;
    st = read_blob("iv2", b->iv2, sizeof(b->iv2), &iv2_len);
    if (EFI_ERROR(st))
        goto out;
    st = read_blob("key.enc", b->key_enc, sizeof(b->key_enc), &enc_len);
    if (EFI_ERROR(st))
        goto out;
    st = read_blob("key.mac", b->key_mac, sizeof(b->key_mac), &mac_len);
    if (EFI_ERROR(st))
        goto out;

    if (iv2_len != 16 || enc_len != 64 || mac_len != 32) {
        printf("FIDO2: malformed blob set\n");
        st = EFI_INVALID_PARAMETER;
        goto out;
    }

    /* Optional scheme/kdf/salt2 files (supports legacy largeBlobKey blobs). */
    int have_salt2 = 0;
    if (!EFI_ERROR(read_blob("salt2", b->salt2, sizeof(b->salt2), &len)) && len == 32)
        have_salt2 = 1;

    if (!EFI_ERROR(read_blob("scheme", tmp, sizeof(tmp) - 1, &len))) {
        trim_ascii(tmp, &len);
        if (len == 11 && memcmp(tmp, "hmac-secret", 11) == 0)
            b->use_hmac_secret = 1;
        else if (len == 9 && memcmp(tmp, "largeblob", 9) == 0)
            b->use_hmac_secret = 0;
        else {
            st = EFI_INVALID_PARAMETER;
            goto out;
        }
    } else {
        b->use_hmac_secret = have_salt2;
    }

    if (b->use_hmac_secret && !have_salt2) {
        printf("FIDO2: hmac-secret selected but salt2 missing\n");
        st = EFI_NOT_FOUND;
        goto out;
    }

    if (!EFI_ERROR(read_blob("kdf", tmp, sizeof(tmp) - 1, &len))) {
        trim_ascii(tmp, &len);
        if (len == 7 && memcmp(tmp, "hkdf-v1", 7) == 0)
            b->use_kdf_v1 = 1;
    }

    st = EFI_SUCCESS;
out:
    (void)gkut2_efi_close_volume();
    return st;
}

static EFI_STATUS try_device(GKUT2_HID *hid, const FIDO2_BLOBS *b, UINT8 key_out[64]) {
    UINT8 req[1536], resp[2048];
    UINT8 cdh[32], qe_x[32], qe_y[32], hmac_key[32], aes_key[32];
    UINT8 pin_tok[64], pin_auth[32], shared[32];
    UINT8 salt_enc[48], salt_auth[32];
    UINT8 k_enc[32], k_mac[32], macmsg[16 + 64], mac[32], plain[64];
    UINTN pin_tok_len = 0, pin_auth_len = 0;
    int pin_proto = 1, has_pin = 0, need_pin = 0, ka_done = 0;
    EFI_STATUS st;

    memset(qe_x, 0, sizeof(qe_x));
    memset(qe_y, 0, sizeof(qe_y));
    memset(hmac_key, 0, sizeof(hmac_key));
    memset(aes_key, 0, sizeof(aes_key));
    memset(pin_tok, 0, sizeof(pin_tok));
    memset(pin_auth, 0, sizeof(pin_auth));
    memset(shared, 0, sizeof(shared));

    st = gkut2_hid_init(hid);
    if (EFI_ERROR(st)) {
        printf("FIDO2: key init failed\n");
        goto cleanup;
    }

    if (!EFI_ERROR(ctap_get_info(hid, &pin_proto, &has_pin))) {
        need_pin = has_pin;
    }

    for (int attempt = 0; attempt < 3; attempt++) {
        st = gkut2_random_bytes(cdh, sizeof(cdh));
        if (EFI_ERROR(st))
            goto cleanup;

        if ((b->use_hmac_secret || need_pin) && !ka_done) {
            st = ctap_key_agreement(hid, pin_proto, qe_x, qe_y, hmac_key, aes_key);
            if (EFI_ERROR(st)) {
                printf("FIDO2: keyAgreement failed\n");
                goto cleanup;
            }
            ka_done = 1;
        }

        pin_auth_len = 0;
        if (need_pin) {
            UINT8 pin_err = 0;
            st = ctap_get_pin_token(hid, pin_proto, qe_x, qe_y, aes_key,
                                    (const char *)b->rp_id.b,
                                    pin_tok, &pin_tok_len, &pin_err);
            if (st == EFI_ABORTED) {
                goto cleanup;
            }
            if (EFI_ERROR(st)) {
                printf("FIDO2: wrong PIN or PIN rejected (0x%02x)\n", pin_err);
                continue;
            }
            ctap_auth(pin_proto, pin_tok, pin_tok_len, cdh, sizeof(cdh),
                      pin_auth, &pin_auth_len);
        }

        CBOR_ENC e;
        req[0] = 0x02; /* authenticatorGetAssertion */
        cbor_enc_init(&e, req + 1, sizeof(req) - 1);
        cbor_put_map(&e, pin_auth_len ? 7 : 5);
        cbor_put_uint(&e, 0x01); cbor_put_text(&e, (const char *)b->rp_id.b);
        cbor_put_uint(&e, 0x02); cbor_put_bytes(&e, cdh, sizeof(cdh));
        cbor_put_uint(&e, 0x03); cbor_put_array(&e, 1);
        cbor_put_map(&e, 2);
        cbor_put_text(&e, "type"); cbor_put_text(&e, "public-key");
        cbor_put_text(&e, "id");   cbor_put_bytes(&e, b->cred_id.b, b->cred_id.len);
        cbor_put_uint(&e, 0x04); cbor_put_map(&e, 1);
        if (b->use_hmac_secret) {
            UINTN salt_enc_len = 0, salt_auth_len = 0;
            st = ctap_aes_encrypt(pin_proto, aes_key, b->salt2, sizeof(b->salt2),
                                  salt_enc, &salt_enc_len);
            if (EFI_ERROR(st))
                goto cleanup;
            ctap_auth(pin_proto, hmac_key, sizeof(hmac_key), salt_enc, salt_enc_len,
                      salt_auth, &salt_auth_len);
            cbor_put_text(&e, "hmac-secret");
            cbor_put_map(&e, (pin_proto == 2) ? 4 : 3);
            cbor_put_uint(&e, 0x01); encode_cose_p256(&e, qe_x, qe_y);
            cbor_put_uint(&e, 0x02); cbor_put_bytes(&e, salt_enc, salt_enc_len);
            cbor_put_uint(&e, 0x03); cbor_put_bytes(&e, salt_auth, salt_auth_len);
            if (pin_proto == 2) {
                cbor_put_uint(&e, 0x04); cbor_put_uint(&e, 2);
            }
        } else {
            cbor_put_text(&e, "largeBlobKey"); cbor_put_true(&e);
        }
        cbor_put_uint(&e, 0x05); cbor_put_map(&e, 1);
        cbor_put_text(&e, "up"); cbor_put_true(&e);
        if (pin_auth_len > 0) {
            cbor_put_uint(&e, 0x06); cbor_put_bytes(&e, pin_auth, pin_auth_len);
            cbor_put_uint(&e, 0x07); cbor_put_uint(&e, (UINT64)pin_proto);
        }
        if (e.error) {
            st = EFI_BUFFER_TOO_SMALL;
            goto cleanup;
        }

        printf("FIDO2: touch your security key to unlock...\n");
        UINTN rlen = 0;
        st = gkut2_hid_xfer(hid, CTAP_CMD_CBOR, req, 1 + e.pos,
                            resp, sizeof(resp), &rlen);
        if (EFI_ERROR(st)) {
            printf("FIDO2: key transfer failed (no touch?)\n");
            goto cleanup;
        }
        if (rlen < 1) {
            st = EFI_DEVICE_ERROR;
            goto cleanup;
        }
        if (resp[0] == 0x36 || resp[0] == 0x38 || resp[0] == 0x31) {
            /* CTAP2_ERR_PIN_REQUIRED / PIN_AUTH_INVALID / PIN_INVALID */
            printf("FIDO2: PIN required or invalid (0x%02x)\n", resp[0]);
            need_pin = 1;
            continue;
        }
        if (resp[0] != 0x00 || rlen < 2) {
            printf("FIDO2: key returned error 0x%02x\n", resp[0]);
            st = EFI_DEVICE_ERROR;
            goto cleanup;
        }

        if (b->use_hmac_secret) {
            UINT8 auth_data[512];
            UINTN ad_len = 0;
            CBOR c;
            cbor_init(&c, resp + 1, rlen - 1);
            if (!cbor_map_find_uint(&c, 0x02) ||
                EFI_ERROR(cbor_get_bytes(&c, auth_data, sizeof(auth_data), &ad_len))) {
                st = EFI_DEVICE_ERROR;
                explicit_bzero(auth_data, sizeof(auth_data));
                goto cleanup;
            }
            st = extract_hmac_secret_from_authdata(auth_data, ad_len,
                                                   pin_proto, aes_key, shared);
            explicit_bzero(auth_data, sizeof(auth_data));
            if (EFI_ERROR(st)) {
                printf("FIDO2: no hmac-secret output (wrong credential?)\n");
                goto cleanup;
            }
        } else {
            UINTN shared_len = 0;
            CBOR c;
            cbor_init(&c, resp + 1, rlen - 1);
            if (!cbor_map_find_uint(&c, 0x07) ||
                EFI_ERROR(cbor_get_bytes(&c, shared, sizeof(shared), &shared_len)) ||
                shared_len != 32) {
                printf("FIDO2: no largeBlobKey output (wrong credential?)\n");
                st = EFI_NOT_FOUND;
                goto cleanup;
            }
        }

        if (b->use_kdf_v1) {
            gkut2_hmac_sha256(shared, 32, (const UINT8 *)"gkut2-fido2-enc-v1", 18, k_enc);
            gkut2_hmac_sha256(shared, 32, (const UINT8 *)"gkut2-fido2-mac-v1", 18, k_mac);
        } else {
            memcpy(k_enc, shared, 32);
            memcpy(k_mac, shared, 32);
        }

        memcpy(macmsg, b->iv2, 16);
        memcpy(macmsg + 16, b->key_enc, 64);
        gkut2_hmac_sha256(k_mac, 32, macmsg, sizeof(macmsg), mac);
        if (gkut2_ct_memcmp(mac, b->key_mac, 32) != 0) {
            printf("FIDO2: key integrity check failed\n");
            st = EFI_DEVICE_ERROR;
            goto cleanup;
        }

        UINT8 iv_local[16];
        memcpy(iv_local, b->iv2, 16);
        memcpy(plain, b->key_enc, 64);
        if (geliboot_crypt(CRYPTO_AES_CBC, GELI_DECRYPT, plain, 64,
                           k_enc, 256, iv_local) != 0) {
            printf("FIDO2: decrypt failed\n");
            explicit_bzero(iv_local, sizeof(iv_local));
            st = EFI_DEVICE_ERROR;
            goto cleanup;
        }
        explicit_bzero(iv_local, sizeof(iv_local));
        memcpy(key_out, plain, 64);
        printf("FIDO2: key released\n");
        st = EFI_SUCCESS;
        goto cleanup;
    }

    st = EFI_ACCESS_DENIED;

cleanup:
    explicit_bzero(req, sizeof(req));
    explicit_bzero(resp, sizeof(resp));
    explicit_bzero(cdh, sizeof(cdh));
    explicit_bzero(qe_x, sizeof(qe_x));
    explicit_bzero(qe_y, sizeof(qe_y));
    explicit_bzero(hmac_key, sizeof(hmac_key));
    explicit_bzero(aes_key, sizeof(aes_key));
    explicit_bzero(pin_tok, sizeof(pin_tok));
    explicit_bzero(pin_auth, sizeof(pin_auth));
    explicit_bzero(shared, sizeof(shared));
    explicit_bzero(salt_enc, sizeof(salt_enc));
    explicit_bzero(salt_auth, sizeof(salt_auth));
    explicit_bzero(k_enc, sizeof(k_enc));
    explicit_bzero(k_mac, sizeof(k_mac));
    explicit_bzero(macmsg, sizeof(macmsg));
    explicit_bzero(mac, sizeof(mac));
    explicit_bzero(plain, sizeof(plain));
    return st;
}

EFI_STATUS gkut2_fido2_unlock(GKUT2_STATE *state, UINT8 key_out[64]) {
    FIDO2_BLOBS blobs;
    GKUT2_HID hids[GKUT2_MAX_HID];
    EFI_STATUS st;

    st = load_blobs(state, &blobs);
    if (EFI_ERROR(st)) {
        explicit_bzero(&blobs, sizeof(blobs));
        return st;
    }

    UINTN n = gkut2_hid_find_all(hids, GKUT2_MAX_HID);
    if (n == 0) {
        printf("FIDO2: no security key found\n");
        explicit_bzero(&blobs, sizeof(blobs));
        return EFI_NOT_FOUND;
    }

    st = EFI_NOT_FOUND;
    for (UINTN i = 0; i < n; i++) {
        st = try_device(&hids[i], &blobs, key_out);
        if (!EFI_ERROR(st))
            break;
    }

    explicit_bzero(&blobs, sizeof(blobs));
    return st;
}

void gkut2_recovery_banner(int require_both) {
    printf("\n");
    printf("  ============================================================\n");
    printf("   Automatic disk unlock is unavailable.\n");
    if (require_both)
        printf("   This disk needs BOTH a matching TPM2 boot state AND\n"
               "   your FIDO2 security key; one of them is missing.\n");
    else
        printf("   (TPM2 policy did not match, or no FIDO2 key was present.)\n");
    printf("\n");
    printf("   Enter your RECOVERY PASSPHRASE at the prompt below to\n");
    printf("   unlock the disk. This is the passphrase you set when you\n");
    printf("   encrypted the disk (kept as a recovery key slot).\n");
    printf("  ============================================================\n");
    printf("\n");
}
