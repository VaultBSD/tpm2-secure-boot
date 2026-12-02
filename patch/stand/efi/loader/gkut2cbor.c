#include "gkut2cbor.h"

#include <string.h>

/* ---------------- encoder ---------------- */

static void write_head(UINT8 *buf, UINTN *pos, UINT8 major, UINT64 arg) {
    UINTN p = *pos;
    UINT8 mt = (UINT8)(major << 5);
    if (arg < 24) {
        buf[p++] = mt | (UINT8)arg;
    } else if (arg <= 0xFF) {
        buf[p++] = mt | 24;
        buf[p++] = (UINT8)arg;
    } else if (arg <= 0xFFFF) {
        buf[p++] = mt | 25;
        buf[p++] = (UINT8)(arg >> 8);
        buf[p++] = (UINT8)arg;
    } else if (arg <= 0xFFFFFFFFULL) {
        buf[p++] = mt | 26;
        for (int i = 3; i >= 0; i--)
            buf[p++] = (UINT8)(arg >> (i * 8));
    } else {
        buf[p++] = mt | 27;
        for (int i = 7; i >= 0; i--)
            buf[p++] = (UINT8)(arg >> (i * 8));
    }
    *pos = p;
}

void cbor_put_uint(UINT8 *buf, UINTN *pos, UINT64 val) { write_head(buf, pos, 0, val); }
void cbor_put_nint(UINT8 *buf, UINTN *pos, UINT64 val) { write_head(buf, pos, 1, val); }
void cbor_put_map(UINT8 *buf, UINTN *pos, UINTN count) { write_head(buf, pos, 5, count); }
void cbor_put_array(UINT8 *buf, UINTN *pos, UINTN count) { write_head(buf, pos, 4, count); }
void cbor_put_true(UINT8 *buf, UINTN *pos) { buf[(*pos)++] = 0xF5; }

void cbor_put_bytes(UINT8 *buf, UINTN *pos, const UINT8 *data, UINTN len) {
    write_head(buf, pos, 2, len);
    memcpy(buf + *pos, data, len);
    *pos += len;
}

void cbor_put_text(UINT8 *buf, UINTN *pos, const char *s) {
    UINTN len = strlen(s);
    write_head(buf, pos, 3, len);
    memcpy(buf + *pos, s, len);
    *pos += len;
}

/* ---------------- decoder ---------------- */

void cbor_init(CBOR *c, const UINT8 *data, UINTN len) {
    c->data = data;
    c->len = len;
    c->pos = 0;
    c->error = 0;
}

int cbor_head(CBOR *c, UINT64 *arg) {
    if (c->error || c->pos >= c->len) {
        c->error = 1;
        return -1;
    }
    UINT8 ib = c->data[c->pos++];
    int major = ib >> 5;
    UINT8 ai = ib & 0x1F;
    UINT64 a = 0;
    if (ai < 24) {
        a = ai;
    } else {
        int n = (ai == 24) ? 1 : (ai == 25) ? 2 : (ai == 26) ? 4 : (ai == 27) ? 8 : 0;
        if (n == 0 || c->pos + n > c->len) {
            c->error = 1;
            return -1;
        }
        for (int i = 0; i < n; i++)
            a = (a << 8) | c->data[c->pos++];
    }
    *arg = a;
    return major;
}

static void skip_payload(CBOR *c, int major, UINT64 arg) {
    switch (major) {
    case 0: case 1: case 7:
        break;
    case 2: case 3:
        if (c->pos + arg > c->len) { c->error = 1; break; }
        c->pos += (UINTN)arg;
        break;
    case 4:
        for (UINT64 i = 0; i < arg && !c->error; i++)
            cbor_skip(c);
        break;
    case 5:
        for (UINT64 i = 0; i < arg * 2 && !c->error; i++)
            cbor_skip(c);
        break;
    case 6:
        cbor_skip(c);
        break;
    default:
        c->error = 1;
    }
}

void cbor_skip(CBOR *c) {
    UINT64 arg;
    int major = cbor_head(c, &arg);
    if (major < 0)
        return;
    skip_payload(c, major, arg);
}

int cbor_map_find_uint(CBOR *c, UINT64 key) {
    UINT64 count;
    int m = cbor_head(c, &count);
    if (m != 5) { c->error = 1; return 0; }
    for (UINT64 i = 0; i < count && !c->error; i++) {
        UINT64 karg;
        int km = cbor_head(c, &karg);
        if (km < 0) return 0;
        if (km == 0 && karg == key)
            return 1;   /* cursor at value head */
        skip_payload(c, km, karg);
        cbor_skip(c);
    }
    return 0;
}

int cbor_map_find_text(CBOR *c, const char *key) {
    UINT64 count;
    int m = cbor_head(c, &count);
    if (m != 5) { c->error = 1; return 0; }
    UINTN klen = strlen(key);
    for (UINT64 i = 0; i < count && !c->error; i++) {
        UINT64 karg;
        int km = cbor_head(c, &karg);
        if (km < 0) return 0;
        if (km == 3 && karg == klen && c->pos + karg <= c->len &&
            memcmp(c->data + c->pos, key, klen) == 0) {
            c->pos += (UINTN)karg;   /* cursor at value head */
            return 1;
        }
        skip_payload(c, km, karg);
        cbor_skip(c);
    }
    return 0;
}

EFI_STATUS cbor_get_bytes(CBOR *c, UINT8 *out, UINTN out_max, UINTN *out_len) {
    UINT64 arg;
    int m = cbor_head(c, &arg);
    if (m != 2 || c->error || c->pos + arg > c->len || arg > out_max)
        return EFI_INVALID_PARAMETER;
    memcpy(out, c->data + c->pos, (UINTN)arg);
    c->pos += (UINTN)arg;
    *out_len = (UINTN)arg;
    return EFI_SUCCESS;
}

EFI_STATUS cbor_get_uint(CBOR *c, UINT64 *val) {
    UINT64 arg;
    int m = cbor_head(c, &arg);
    if (m != 0 || c->error)
        return EFI_INVALID_PARAMETER;
    *val = arg;
    return EFI_SUCCESS;
}