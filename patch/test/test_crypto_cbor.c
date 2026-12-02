#define _DEFAULT_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#include "gkut2cbor.h"
#include "gkut2crypto.h"
#include "gkut2parse.h"
#include "gkut2util.h"
#include <bearssl_ec.h>
#include <crypto/rijndael/rijndael.h>
#include <crypto/sha2/sha256.h>

/* ---- Host OpenSSL-backed shims for stand/ crypto primitives ---- */

int SHA256_Init(SHA256_CTX *ctx) {
    ctx->mdctx = EVP_MD_CTX_new();
    return ctx->mdctx != NULL && EVP_DigestInit_ex(ctx->mdctx, EVP_sha256(), NULL) == 1;
}

int SHA256_Update(SHA256_CTX *ctx, const void *data, size_t len) {
    return EVP_DigestUpdate(ctx->mdctx, data, len) == 1;
}

int SHA256_Final(unsigned char out[SHA256_DIGEST_LENGTH], SHA256_CTX *ctx) {
    unsigned int outl = 0;
    int ok = EVP_DigestFinal_ex(ctx->mdctx, out, &outl) == 1 && outl == SHA256_DIGEST_LENGTH;
    EVP_MD_CTX_free(ctx->mdctx);
    ctx->mdctx = NULL;
    return ok;
}

int rijndaelKeySetupEnc(uint32_t rk[4 * (RIJNDAEL_MAXNR + 1)],
                        const uint8_t key[], int keybits) {
    assert(keybits == 128);
    memcpy(rk, key, 16);
    return 10;
}

void rijndaelEncrypt(const uint32_t rk[4 * (RIJNDAEL_MAXNR + 1)], int nr,
                     const uint8_t pt[16], uint8_t ct[16]) {
    (void)nr;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0;
    assert(ctx != NULL);
    assert(EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, (const unsigned char *)rk, NULL) == 1);
    assert(EVP_CIPHER_CTX_set_padding(ctx, 0) == 1);
    assert(EVP_EncryptUpdate(ctx, ct, &outl, pt, 16) == 1 && outl == 16);
    EVP_CIPHER_CTX_free(ctx);
}

static size_t shim_p256_mulgen(unsigned char *R, const unsigned char *x,
                               size_t xlen, int curve) {
    assert(curve == BR_EC_secp256r1);
    EC_GROUP *grp = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    BIGNUM *bn = BN_bin2bn(x, (int)xlen, NULL);
    EC_POINT *pt = EC_POINT_new(grp);
    assert(grp && bn && pt);
    assert(EC_POINT_mul(grp, pt, bn, NULL, NULL, NULL) == 1);
    size_t len = EC_POINT_point2oct(grp, pt, POINT_CONVERSION_UNCOMPRESSED, R, 65, NULL);
    EC_POINT_free(pt);
    BN_free(bn);
    EC_GROUP_free(grp);
    return len;
}

static uint32_t shim_p256_mul(unsigned char *G, size_t Glen,
                              const unsigned char *x, size_t xlen, int curve) {
    assert(curve == BR_EC_secp256r1);
    EC_GROUP *grp = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    BIGNUM *bn = BN_bin2bn(x, (int)xlen, NULL);
    EC_POINT *pt = EC_POINT_new(grp);
    EC_POINT *res = EC_POINT_new(grp);
    uint32_t ok = 0;
    if (EC_POINT_oct2point(grp, pt, G, Glen, NULL) == 1 &&
        !EC_POINT_is_at_infinity(grp, pt) &&
        EC_POINT_is_on_curve(grp, pt, NULL) == 1 &&
        EC_POINT_mul(grp, res, NULL, pt, bn, NULL) == 1 &&
        !EC_POINT_is_at_infinity(grp, res) &&
        EC_POINT_point2oct(grp, res, POINT_CONVERSION_UNCOMPRESSED, G, Glen, NULL) == Glen) {
        ok = 1;
    }
    EC_POINT_free(res);
    EC_POINT_free(pt);
    BN_free(bn);
    EC_GROUP_free(grp);
    return ok;
}

const br_ec_impl br_ec_p256_m31 = {
    .supported_curves = (1U << BR_EC_secp256r1),
    .generator = NULL,
    .order = NULL,
    .xoff = NULL,
    .mul = shim_p256_mul,
    .mulgen = shim_p256_mulgen,
};

EFI_STATUS gkut2_random_bytes(UINT8 *output, UINTN length) {
    return (RAND_bytes(output, (int)length) == 1) ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}

/* ---- Test cases ---- */

static void test_cbor_hardening(void) {
    /* 1. Bounded encoder catches overflow cleanly. */
    UINT8 small[4];
    CBOR_ENC e;
    cbor_enc_init(&e, small, sizeof(small));
    cbor_put_text(&e, "hello");
    assert(e.error == 1);

    /* 2. Encode + decode map with uint, nint, text, bool, bytes, array. */
    UINT8 buf[256];
    cbor_enc_init(&e, buf, sizeof(buf));
    cbor_put_map(&e, 4);
    cbor_put_uint(&e, 1);   cbor_put_array(&e, 2); cbor_put_uint(&e, 2); cbor_put_uint(&e, 1);
    cbor_put_nint(&e, 1);   cbor_put_bytes(&e, (const UINT8 *)"\xAA\xBB", 2); /* key -2 */
    cbor_put_text(&e, "clientPin"); cbor_put_true(&e);
    cbor_put_text(&e, "falseKey");  cbor_put_false(&e);
    assert(e.error == 0);

    CBOR c;
    cbor_init(&c, buf, e.pos);
    assert(cbor_map_find_uint(&c, 1) == 1);
    assert(cbor_array_has_uint(&c, 2) == 1);

    cbor_init(&c, buf, e.pos);
    assert(cbor_map_find_nint(&c, 1) == 1);
    UINT8 outb[8];
    UINTN outl = 0;
    assert(cbor_get_bytes(&c, outb, sizeof(outb), &outl) == EFI_SUCCESS);
    assert(outl == 2 && outb[0] == 0xAA && outb[1] == 0xBB);

    cbor_init(&c, buf, e.pos);
    int bv = -1;
    assert(cbor_map_find_text(&c, "clientPin") == 1);
    assert(cbor_get_bool(&c, &bv) == EFI_SUCCESS && bv == 1);

    cbor_init(&c, buf, e.pos);
    assert(cbor_map_find_text(&c, "falseKey") == 1);
    assert(cbor_get_bool(&c, &bv) == EFI_SUCCESS && bv == 0);

    /* 3. Integer overflow malformed byte string length (0x5B + UINT64_MAX). */
    const UINT8 ovf_bstr[] = { 0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    cbor_init(&c, ovf_bstr, sizeof(ovf_bstr));
    cbor_skip(&c);
    assert(c.error == 1);

    /* 4. Integer overflow map count (0xBB + UINT64_MAX/2 + 1). */
    const UINT8 ovf_map[] = { 0xBB, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
    cbor_init(&c, ovf_map, sizeof(ovf_map));
    assert(cbor_map_find_uint(&c, 1) == 0 && c.error == 1);

    /* 5. Deeply nested arrays (> CBOR_MAX_DEPTH) must set error without stack overflow. */
    UINT8 deep[32];
    memset(deep, 0x81, sizeof(deep)); /* array(1) * 32 */
    cbor_init(&c, deep, sizeof(deep));
    cbor_skip(&c);
    assert(c.error == 1);

    printf("test_cbor_hardening: PASS\n");
}

static void test_hmac_hkdf_vectors(void) {
    /* RFC 4231 Test Case 2 ("Jefe", "what do ya want for nothing?") */
    const UINT8 key2[] = "Jefe";
    const UINT8 msg2[] = "what do ya want for nothing?";
    const UINT8 want2[32] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
        0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
        0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
    };
    UINT8 got[32];
    gkut2_hmac_sha256(key2, 4, msg2, 28, got);
    assert(gkut2_ct_memcmp(got, want2, 32) == 0);

    /* RFC 5869 Test Case 1 (SHA-256) */
    const UINT8 ikm[22] = {
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b
    };
    const UINT8 salt[13] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c
    };
    const UINT8 info[10] = {
        0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9
    };
    const UINT8 want_okm[42] = {
        0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,
        0x2f,0x2a,0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,
        0xec,0xc4,0xc5,0xbf,0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65
    };
    UINT8 okm[42];
    gkut2_hkdf_sha256(salt, sizeof(salt), ikm, sizeof(ikm),
                      info, sizeof(info), okm, sizeof(okm));
    assert(gkut2_ct_memcmp(okm, want_okm, sizeof(want_okm)) == 0);

    /* ct_memcmp embedded NUL test (regression against strncmp bug). */
    UINT8 a[32] = { 0x00, 0x11 };
    UINT8 b[32] = { 0x00, 0x22 };
    assert(gkut2_ct_memcmp(a, b, 32) != 0);
    assert(gkut2_ct_memcmp(a, a, 32) == 0);

    printf("test_hmac_hkdf_vectors: PASS\n");
}

static void test_p256_ecdh_and_cfb(void) {
    UINT8 priv1[32], x1[32], y1[32];
    UINT8 priv2[32], x2[32], y2[32];
    UINT8 z1[32], z2[32];

    assert(gkut2_p256_keygen(priv1, x1, y1) == EFI_SUCCESS);
    assert(gkut2_p256_keygen(priv2, x2, y2) == EFI_SUCCESS);
    assert(gkut2_p256_ecdh(priv1, x2, y2, z1) == EFI_SUCCESS);
    assert(gkut2_p256_ecdh(priv2, x1, y1, z2) == EFI_SUCCESS);
    assert(gkut2_ct_memcmp(z1, z2, 32) == 0);

    /* Reject off-curve / zero point. */
    UINT8 bad[32] = {0};
    assert(gkut2_p256_ecdh(priv1, bad, bad, z1) != EFI_SUCCESS);

    /* AES-128-CFB round-trip against OpenSSL EVP_aes_128_cfb128(). */
    const UINT8 key[16] = {
        0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,
        0x38,0x39,0x61,0x62,0x63,0x64,0x65,0x66
    };
    const UINT8 iv[16]  = {
        0x66,0x65,0x64,0x63,0x62,0x61,0x39,0x38,
        0x37,0x36,0x35,0x34,0x33,0x32,0x31,0x30
    };
    UINT8 pt[64], ct[64];
    assert(RAND_bytes(pt, sizeof(pt)) == 1);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0;
    assert(EVP_EncryptInit_ex(ctx, EVP_aes_128_cfb128(), NULL, key, iv) == 1);
    assert(EVP_EncryptUpdate(ctx, ct, &outl, pt, sizeof(pt)) == 1 && outl == sizeof(pt));
    EVP_CIPHER_CTX_free(ctx);

    gkut2_aes128_cfb_decrypt(key, iv, ct, sizeof(ct));
    assert(gkut2_ct_memcmp(ct, pt, sizeof(pt)) == 0);

    /* TPM2 KDFe + KDFa determinism check. */
    UINT8 kdfe1[32], kdfe2[32], kdfa1[32], kdfa2[32];
    gkut2_kdfe_sha256(z1, 32, "SECRET", x1, 32, x2, 32, kdfe1, 32);
    gkut2_kdfe_sha256(z2, 32, "SECRET", x1, 32, x2, 32, kdfe2, 32);
    assert(gkut2_ct_memcmp(kdfe1, kdfe2, 32) == 0);
    gkut2_kdfa_sha256(kdfe1, 32, "ATH", x1, 16, x2, 16, 256, kdfa1);
    gkut2_kdfa_sha256(kdfe2, 32, "ATH", x1, 16, x2, 16, 256, kdfa2);
    assert(gkut2_ct_memcmp(kdfa1, kdfa2, 32) == 0);

    printf("test_p256_ecdh_and_cfb: PASS\n");
}

static void test_pcr_parse_and_composite_xor(void) {
    char spec[] = "sha256:0,2,4,7,8";
    TPMI_ALG_HASH alg = 0;
    BYTE sel[PCR_SELECT_MAX];
    BYTE sz = 0;
    assert(gkut2_parse_efivar_policy_spec(spec, &alg, sel, &sz) == EFI_SUCCESS);
    assert(alg == TPM_ALG_SHA256);
    assert(sz == 3);
    assert((sel[0] & ((1 << 0) | (1 << 2) | (1 << 4) | (1 << 7))) == 0x95);
    assert((sel[1] & (1 << 0)) == 1);

    /* Composite XOR split/recombine invariant. */
    UINT8 key[64], tpm[64], fido[64], out[64];
    assert(RAND_bytes(key, sizeof(key)) == 1);
    assert(RAND_bytes(tpm, sizeof(tpm)) == 1);
    for (int i = 0; i < 64; i++) fido[i] = key[i] ^ tpm[i];
    for (int i = 0; i < 64; i++) out[i] = tpm[i] ^ fido[i];
    assert(gkut2_ct_memcmp(key, out, 64) == 0);

    printf("test_pcr_parse_and_composite_xor: PASS\n");
}

int main(void) {
    test_cbor_hardening();
    test_hmac_hkdf_vectors();
    test_p256_ecdh_and_cfb();
    test_pcr_parse_and_composite_xor();
    printf("ALL CRYPTO/CBOR TESTS PASSED\n");
    return 0;
}
