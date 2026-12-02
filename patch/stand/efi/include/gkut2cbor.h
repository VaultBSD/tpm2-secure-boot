#ifndef _GKUT2_CBOR_H_
#define _GKUT2_CBOR_H_

#include <efi.h>

/* Minimal CBOR (RFC 8949) subset for CTAP2 with bounded encoding and
 * overflow/recursion-safe decoding. */

#define CBOR_MAX_DEPTH 16

/* ---- bounded encoder ---- */
typedef struct {
    UINT8 *buf;
    UINTN max;
    UINTN pos;
    int error;
} CBOR_ENC;

void cbor_enc_init(CBOR_ENC *e, UINT8 *buf, UINTN max);
void cbor_put_uint(CBOR_ENC *e, UINT64 val);
void cbor_put_nint(CBOR_ENC *e, UINT64 val);   /* negative int: -1 - val */
void cbor_put_bytes(CBOR_ENC *e, const UINT8 *data, UINTN len);
void cbor_put_text(CBOR_ENC *e, const char *s);
void cbor_put_map(CBOR_ENC *e, UINTN count);
void cbor_put_array(CBOR_ENC *e, UINTN count);
void cbor_put_true(CBOR_ENC *e);
void cbor_put_false(CBOR_ENC *e);

/* ---- decoder ---- */
typedef struct {
    const UINT8 *data;
    UINTN len;
    UINTN pos;
    int error;
} CBOR;

void cbor_init(CBOR *c, const UINT8 *data, UINTN len);
int cbor_head(CBOR *c, UINT64 *arg);
void cbor_skip(CBOR *c);
int cbor_map_find_uint(CBOR *c, UINT64 key);
int cbor_map_find_nint(CBOR *c, UINT64 nint_arg);
int cbor_map_find_text(CBOR *c, const char *key);
EFI_STATUS cbor_get_bytes(CBOR *c, UINT8 *out, UINTN out_max, UINTN *out_len);
EFI_STATUS cbor_get_uint(CBOR *c, UINT64 *val);
EFI_STATUS cbor_get_bool(CBOR *c, int *val);
int cbor_array_has_uint(CBOR *c, UINT64 target);

#endif
