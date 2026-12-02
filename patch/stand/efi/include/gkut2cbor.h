#ifndef _GKUT2_CBOR_H_
#define _GKUT2_CBOR_H_

#include <efi.h>

/* Minimal CBOR (RFC 8949) subset for CTAP2: unsigned ints, byte/text strings,
 * arrays, maps, booleans. Enough for GetAssertion + largeBlobKey. */

/* ---- encoder (append to buf at *pos) ---- */
void cbor_put_uint(UINT8 *buf, UINTN *pos, UINT64 val);
void cbor_put_nint(UINT8 *buf, UINTN *pos, UINT64 val);   /* negative int */
void cbor_put_bytes(UINT8 *buf, UINTN *pos, const UINT8 *data, UINTN len);
void cbor_put_text(UINT8 *buf, UINTN *pos, const char *s);
void cbor_put_map(UINT8 *buf, UINTN *pos, UINTN count);
void cbor_put_array(UINT8 *buf, UINTN *pos, UINTN count);
void cbor_put_true(UINT8 *buf, UINTN *pos);

/* ---- decoder ---- */
typedef struct {
    const UINT8 *data;
    UINTN len;
    UINTN pos;
    int error;
} CBOR;

void cbor_init(CBOR *c, const UINT8 *data, UINTN len);
/* Read the next item's major type (0..7) and argument value. For strings/
 * arrays/maps the argument is the length/count; *pos advances past the head
 * only (not the payload). Returns major type, or -1 on error. */
int cbor_head(CBOR *c, UINT64 *arg);
/* Skip a whole item (head + payload). */
void cbor_skip(CBOR *c);
/* In a map, find the value for an unsigned integer key; positions cursor at
 * the value head. Returns 1 if found, 0 if not. */
int cbor_map_find_uint(CBOR *c, UINT64 key);
/* In a map, find the value for a text key. */
int cbor_map_find_text(CBOR *c, const char *key);
/* Read a byte string payload into out (up to out_max); sets *out_len. */
EFI_STATUS cbor_get_bytes(CBOR *c, UINT8 *out, UINTN out_max, UINTN *out_len);
/* Read an unsigned integer item. */
EFI_STATUS cbor_get_uint(CBOR *c, UINT64 *val);

#endif