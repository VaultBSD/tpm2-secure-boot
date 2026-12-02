#ifndef _GKUT2_CRYPTO_H_
#define _GKUT2_CRYPTO_H_

#include <efi.h>
#include <stddef.h>

/* Constant-time buffer comparison (returns 0 if equal, non-zero otherwise). */
int gkut2_ct_memcmp(const void *a, const void *b, size_t len);

/* RFC 2104 HMAC-SHA256. */
void gkut2_hmac_sha256(const UINT8 *key, UINTN keylen,
                       const UINT8 *msg, UINTN msglen, UINT8 out[32]);

/* RFC 5869 HKDF-SHA256 (supports okm_len <= 64). */
void gkut2_hkdf_sha256(const UINT8 *salt, UINTN salt_len,
                       const UINT8 *ikm, UINTN ikm_len,
                       const UINT8 *info, UINTN info_len,
                       UINT8 *okm, UINTN okm_len);

/* TPM 2.0 Part 1 KDFe (SP 800-56A Concat KDF with SHA-256). */
void gkut2_kdfe_sha256(const UINT8 *z, UINTN z_len, const char *label,
                       const UINT8 *party_u, UINTN u_len,
                       const UINT8 *party_v, UINTN v_len,
                       UINT8 *out, UINTN out_len);

/* TPM 2.0 Part 1 KDFa (Counter-mode HMAC-SHA256 KDF). */
void gkut2_kdfa_sha256(const UINT8 *key, UINTN key_len, const char *label,
                       const UINT8 *ctx_u, UINTN u_len,
                       const UINT8 *ctx_v, UINTN v_len,
                       UINT32 bits, UINT8 *out);

/* NIST P-256 ephemeral keypair generation and ECDH shared X-coordinate. */
EFI_STATUS gkut2_p256_keygen(UINT8 priv[32], UINT8 pub_x[32], UINT8 pub_y[32]);
EFI_STATUS gkut2_p256_ecdh(const UINT8 priv[32],
                           const UINT8 peer_x[32], const UINT8 peer_y[32],
                           UINT8 shared_x[32]);

/* Full-block AES-128-CFB decryption in place (TPM 2.0 parameter encryption). */
void gkut2_aes128_cfb_decrypt(const UINT8 key[16], const UINT8 iv[16],
                              UINT8 *buf, UINTN len);

#endif /* _GKUT2_CRYPTO_H_ */
