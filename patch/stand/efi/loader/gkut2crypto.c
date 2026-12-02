#include "gkut2crypto.h"
#include "gkut2util.h"

#include <string.h>
#include <crypto/sha2/sha256.h>
#include <crypto/rijndael/rijndael.h>
#include <bearssl_ec.h>

/* NIST P-256 subgroup order n (big-endian). */
static const UINT8 P256_ORDER[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
    0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
};

int gkut2_ct_memcmp(const void *a, const void *b, size_t len) {
    const volatile UINT8 *pa = (const volatile UINT8 *)a;
    const volatile UINT8 *pb = (const volatile UINT8 *)b;
    UINT8 diff = 0;

    for (size_t i = 0; i < len; i++) {
        diff |= pa[i] ^ pb[i];
    }
    return (int)diff;
}

void gkut2_hmac_sha256(const UINT8 *key, UINTN keylen,
                       const UINT8 *msg, UINTN msglen, UINT8 out[32]) {
    UINT8 k[64];
    UINT8 ipad[64];
    UINT8 opad[64];
    UINT8 inner[32];
    SHA256_CTX ctx;

    memset(k, 0, sizeof(k));
    if (keylen > sizeof(k)) {
        SHA256_Init(&ctx);
        SHA256_Update(&ctx, key, keylen);
        SHA256_Final(k, &ctx);
    } else if (keylen > 0) {
        memcpy(k, key, keylen);
    }

    for (UINTN i = 0; i < sizeof(k); i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5C;
    }

    SHA256_Init(&ctx);
    SHA256_Update(&ctx, ipad, sizeof(ipad));
    if (msglen > 0) {
        SHA256_Update(&ctx, msg, msglen);
    }
    SHA256_Final(inner, &ctx);

    SHA256_Init(&ctx);
    SHA256_Update(&ctx, opad, sizeof(opad));
    SHA256_Update(&ctx, inner, sizeof(inner));
    SHA256_Final(out, &ctx);

    explicit_bzero(k, sizeof(k));
    explicit_bzero(ipad, sizeof(ipad));
    explicit_bzero(opad, sizeof(opad));
    explicit_bzero(inner, sizeof(inner));
    explicit_bzero(&ctx, sizeof(ctx));
}

void gkut2_hkdf_sha256(const UINT8 *salt, UINTN salt_len,
                       const UINT8 *ikm, UINTN ikm_len,
                       const UINT8 *info, UINTN info_len,
                       UINT8 *okm, UINTN okm_len) {
    UINT8 zero_salt[32];
    UINT8 prk[32];
    UINT8 t[32];
    UINT8 msg[32 + 128 + 1];
    UINTN pos = 0;
    UINTN t_len = 0;
    UINT8 counter = 1;

    if (okm_len == 0) {
        return;
    }

    if (salt == NULL || salt_len == 0) {
        memset(zero_salt, 0, sizeof(zero_salt));
        salt = zero_salt;
        salt_len = sizeof(zero_salt);
    }

    gkut2_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);

    while (pos < okm_len) {
        UINTN mlen = 0;
        if (t_len > 0) {
            memcpy(msg + mlen, t, t_len);
            mlen += t_len;
        }
        if (info != NULL && info_len > 0) {
            UINTN copy_len = info_len;
            if (copy_len > sizeof(msg) - mlen - 1) {
                copy_len = sizeof(msg) - mlen - 1;
            }
            memcpy(msg + mlen, info, copy_len);
            mlen += copy_len;
        }
        msg[mlen++] = counter++;
        gkut2_hmac_sha256(prk, sizeof(prk), msg, mlen, t);
        t_len = sizeof(t);

        UINTN take = okm_len - pos;
        if (take > t_len) {
            take = t_len;
        }
        memcpy(okm + pos, t, take);
        pos += take;
    }

    explicit_bzero(zero_salt, sizeof(zero_salt));
    explicit_bzero(prk, sizeof(prk));
    explicit_bzero(t, sizeof(t));
    explicit_bzero(msg, sizeof(msg));
}

static void put_be32(UINT8 out[4], UINT32 v) {
    out[0] = (UINT8)(v >> 24);
    out[1] = (UINT8)(v >> 16);
    out[2] = (UINT8)(v >> 8);
    out[3] = (UINT8)v;
}

void gkut2_kdfe_sha256(const UINT8 *z, UINTN z_len, const char *label,
                       const UINT8 *party_u, UINTN u_len,
                       const UINT8 *party_v, UINTN v_len,
                       UINT8 *out, UINTN out_len) {
    UINT8 ctr_be[4];
    UINT8 digest[32];
    SHA256_CTX ctx;
    UINT32 counter = 1;
    UINTN pos = 0;
    UINTN label_len = (label != NULL) ? (strlen(label) + 1) : 0;

    while (pos < out_len) {
        put_be32(ctr_be, counter++);
        SHA256_Init(&ctx);
        SHA256_Update(&ctx, ctr_be, sizeof(ctr_be));
        if (z != NULL && z_len > 0) {
            SHA256_Update(&ctx, z, z_len);
        }
        if (label_len > 0) {
            SHA256_Update(&ctx, label, label_len);
        }
        if (party_u != NULL && u_len > 0) {
            SHA256_Update(&ctx, party_u, u_len);
        }
        if (party_v != NULL && v_len > 0) {
            SHA256_Update(&ctx, party_v, v_len);
        }
        SHA256_Final(digest, &ctx);

        UINTN take = out_len - pos;
        if (take > sizeof(digest)) {
            take = sizeof(digest);
        }
        memcpy(out + pos, digest, take);
        pos += take;
    }

    explicit_bzero(digest, sizeof(digest));
    explicit_bzero(&ctx, sizeof(ctx));
}

void gkut2_kdfa_sha256(const UINT8 *key, UINTN key_len, const char *label,
                       const UINT8 *ctx_u, UINTN u_len,
                       const UINT8 *ctx_v, UINTN v_len,
                       UINT32 bits, UINT8 *out) {
    UINT8 msg[256];
    UINT8 digest[32];
    UINTN out_len = (bits + 7) / 8;
    UINTN label_len = (label != NULL) ? (strlen(label) + 1) : 0;
    UINT32 counter = 1;
    UINTN pos = 0;

    while (pos < out_len) {
        UINTN mlen = 0;
        if (4 + label_len + u_len + v_len + 4 > sizeof(msg)) {
            break;
        }
        put_be32(msg + mlen, counter++);
        mlen += 4;
        if (label_len > 0) {
            memcpy(msg + mlen, label, label_len);
            mlen += label_len;
        }
        if (ctx_u != NULL && u_len > 0) {
            memcpy(msg + mlen, ctx_u, u_len);
            mlen += u_len;
        }
        if (ctx_v != NULL && v_len > 0) {
            memcpy(msg + mlen, ctx_v, v_len);
            mlen += v_len;
        }
        put_be32(msg + mlen, bits);
        mlen += 4;

        gkut2_hmac_sha256(key, key_len, msg, mlen, digest);

        UINTN take = out_len - pos;
        if (take > sizeof(digest)) {
            take = sizeof(digest);
        }
        memcpy(out + pos, digest, take);
        pos += take;
    }

    explicit_bzero(msg, sizeof(msg));
    explicit_bzero(digest, sizeof(digest));
}

static int p256_scalar_valid(const UINT8 s[32]) {
    int nonzero = 0;
    for (int i = 0; i < 32; i++) {
        if (s[i] != 0) {
            nonzero = 1;
            break;
        }
    }
    if (!nonzero) {
        return 0;
    }
    for (int i = 0; i < 32; i++) {
        if (s[i] < P256_ORDER[i]) {
            return 1;
        }
        if (s[i] > P256_ORDER[i]) {
            return 0;
        }
    }
    return 0; /* equal to order */
}

EFI_STATUS gkut2_p256_keygen(UINT8 priv[32], UINT8 pub_x[32], UINT8 pub_y[32]) {
    UINT8 pt[65];
    EFI_STATUS st;

    for (int attempt = 0; attempt < 32; attempt++) {
        st = gkut2_random_bytes(priv, 32);
        if (EFI_ERROR(st)) {
            explicit_bzero(priv, 32);
            return st;
        }
        if (p256_scalar_valid(priv)) {
            size_t len = br_ec_p256_m31.mulgen(pt, priv, 32, BR_EC_secp256r1);
            if (len != sizeof(pt) || pt[0] != 0x04) {
                explicit_bzero(priv, 32);
                explicit_bzero(pt, sizeof(pt));
                return EFI_DEVICE_ERROR;
            }
            memcpy(pub_x, pt + 1, 32);
            memcpy(pub_y, pt + 33, 32);
            explicit_bzero(pt, sizeof(pt));
            return EFI_SUCCESS;
        }
    }

    explicit_bzero(priv, 32);
    return EFI_DEVICE_ERROR;
}

EFI_STATUS gkut2_p256_ecdh(const UINT8 priv[32],
                           const UINT8 peer_x[32], const UINT8 peer_y[32],
                           UINT8 shared_x[32]) {
    UINT8 pt[65];
    uint32_t ok;

    if (!p256_scalar_valid(priv)) {
        return EFI_INVALID_PARAMETER;
    }

    pt[0] = 0x04;
    memcpy(pt + 1, peer_x, 32);
    memcpy(pt + 33, peer_y, 32);

    ok = br_ec_p256_m31.mul(pt, sizeof(pt), priv, 32, BR_EC_secp256r1);
    if (ok != 1) {
        explicit_bzero(pt, sizeof(pt));
        return EFI_INVALID_PARAMETER;
    }

    memcpy(shared_x, pt + 1, 32);
    explicit_bzero(pt, sizeof(pt));
    return EFI_SUCCESS;
}

void gkut2_aes128_cfb_decrypt(const UINT8 key[16], const UINT8 iv[16],
                              UINT8 *buf, UINTN len) {
    uint32_t rk[4 * (RIJNDAEL_MAXNR + 1)];
    UINT8 shift[16];
    UINT8 keystream[16];
    UINT8 next_shift[16];
    int nr;

    nr = rijndaelKeySetupEnc(rk, key, 128);
    memcpy(shift, iv, sizeof(shift));

    for (UINTN off = 0; off < len; off += 16) {
        UINTN chunk = len - off;
        if (chunk > 16) {
            chunk = 16;
        }
        rijndaelEncrypt(rk, nr, shift, keystream);
        for (UINTN j = 0; j < chunk; j++) {
            UINT8 c = buf[off + j];
            buf[off + j] = c ^ keystream[j];
            next_shift[j] = c;
        }
        if (chunk == 16) {
            memcpy(shift, next_shift, 16);
        }
    }

    explicit_bzero(rk, sizeof(rk));
    explicit_bzero(shift, sizeof(shift));
    explicit_bzero(keystream, sizeof(keystream));
    explicit_bzero(next_shift, sizeof(next_shift));
}
