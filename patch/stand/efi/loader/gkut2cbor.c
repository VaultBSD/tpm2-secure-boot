#include "gkut2cbor.h"

#include <stdint.h>
#include <string.h>

/* ---------------- bounded encoder ---------------- */

void cbor_enc_init(CBOR_ENC *e, UINT8 *buf, UINTN max) {
    e->buf = buf;
    e->max = max;
    e->pos = 0;
    e->error = (buf == NULL) ? 1 : 0;
}

static void write_head(CBOR_ENC *e, UINT8 major, UINT64 arg) {
    if (e->error) {
        return;
    }
    UINT8 mt = (UINT8)(major << 5);
    UINTN need = (arg < 24) ? 1 :
                 (arg <= 0xFF) ? 2 :
                 (arg <= 0xFFFF) ? 3 :
                 (arg <= 0xFFFFFFFFULL) ? 5 : 9;
    if (need > e->max - e->pos) {
        e->error = 1;
        return;
    }
    if (arg < 24) {
        e->buf[e->pos++] = mt | (UINT8)arg;
    } else if (arg <= 0xFF) {
        e->buf[e->pos++] = mt | 24;
        e->buf[e->pos++] = (UINT8)arg;
    } else if (arg <= 0xFFFF) {
        e->buf[e->pos++] = mt | 25;
        e->buf[e->pos++] = (UINT8)(arg >> 8);
        e->buf[e->pos++] = (UINT8)arg;
    } else if (arg <= 0xFFFFFFFFULL) {
        e->buf[e->pos++] = mt | 26;
        for (int i = 3; i >= 0; i--)
            e->buf[e->pos++] = (UINT8)(arg >> (i * 8));
    } else {
        e->buf[e->pos++] = mt | 27;
        for (int i = 7; i >= 0; i--)
            e->buf[e->pos++] = (UINT8)(arg >> (i * 8));
    }
}

void cbor_put_uint(CBOR_ENC *e, UINT64 val) { write_head(e, 0, val); }
void cbor_put_nint(CBOR_ENC *e, UINT64 val) { write_head(e, 1, val); }
void cbor_put_map(CBOR_ENC *e, UINTN count) { write_head(e, 5, count); }
void cbor_put_array(CBOR_ENC *e, UINTN count) { write_head(e, 4, count); }

void cbor_put_true(CBOR_ENC *e) {
    if (e->error || 1 > e->max - e->pos) {
        e->error = 1;
        return;
    }
    e->buf[e->pos++] = 0xF5;
}

void cbor_put_false(CBOR_ENC *e) {
    if (e->error || 1 > e->max - e->pos) {
        e->error = 1;
        return;
    }
    e->buf[e->pos++] = 0xF4;
}

void cbor_put_bytes(CBOR_ENC *e, const UINT8 *data, UINTN len) {
    write_head(e, 2, len);
    if (e->error || len > e->max - e->pos) {
        e->error = 1;
        return;
    }
    if (len > 0) {
        memcpy(e->buf + e->pos, data, len);
        e->pos += len;
    }
}

void cbor_put_text(CBOR_ENC *e, const char *s) {
    UINTN len = strlen(s);
    write_head(e, 3, len);
    if (e->error || len > e->max - e->pos) {
        e->error = 1;
        return;
    }
    if (len > 0) {
        memcpy(e->buf + e->pos, s, len);
        e->pos += len;
    }
}

/* ---------------- hardened decoder ---------------- */

void cbor_init(CBOR *c, const UINT8 *data, UINTN len) {
    c->data = data;
    c->len = len;
    c->pos = 0;
    c->error = (data == NULL && len > 0) ? 1 : 0;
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
        UINTN n = (ai == 24) ? 1 : (ai == 25) ? 2 : (ai == 26) ? 4 : (ai == 27) ? 8 : 0;
        if (n == 0 || n > c->len - c->pos) {
            c->error = 1;
            return -1;
        }
        for (UINTN i = 0; i < n; i++)
            a = (a << 8) | c->data[c->pos++];
    }
    *arg = a;
    return major;
}

static void cbor_skip_depth(CBOR *c, int depth);

static void skip_payload_depth(CBOR *c, int major, UINT64 arg, int depth) {
    if (depth >= CBOR_MAX_DEPTH) {
        c->error = 1;
        return;
    }
    switch (major) {
    case 0:
    case 1:
    case 7:
        break;
    case 2:
    case 3:
        if (arg > (UINT64)(c->len - c->pos)) {
            c->error = 1;
            break;
        }
        c->pos += (UINTN)arg;
        break;
    case 4:
        if (arg > (UINT64)(c->len - c->pos)) {
            c->error = 1;
            break;
        }
        for (UINT64 i = 0; i < arg && !c->error; i++)
            cbor_skip_depth(c, depth + 1);
        break;
    case 5:
        if (arg > UINT64_MAX / 2 || arg > (UINT64)(c->len - c->pos)) {
            c->error = 1;
            break;
        }
        for (UINT64 i = 0; i < arg * 2 && !c->error; i++)
            cbor_skip_depth(c, depth + 1);
        break;
    case 6:
        cbor_skip_depth(c, depth + 1);
        break;
    default:
        c->error = 1;
    }
}

static void cbor_skip_depth(CBOR *c, int depth) {
    if (depth >= CBOR_MAX_DEPTH) {
        c->error = 1;
        return;
    }
    UINT64 arg;
    int major = cbor_head(c, &arg);
    if (major < 0)
        return;
    skip_payload_depth(c, major, arg, depth);
}

void cbor_skip(CBOR *c) {
    cbor_skip_depth(c, 0);
}

int cbor_map_find_uint(CBOR *c, UINT64 key) {
    UINT64 count;
    int m = cbor_head(c, &count);
    if (m != 5 || count > (UINT64)(c->len - c->pos)) {
        c->error = 1;
        return 0;
    }
    for (UINT64 i = 0; i < count && !c->error; i++) {
        UINT64 karg;
        int km = cbor_head(c, &karg);
        if (km < 0)
            return 0;
        if (km == 0 && karg == key)
            return 1;   /* cursor at value head */
        skip_payload_depth(c, km, karg, 1);
        cbor_skip_depth(c, 1);
    }
    return 0;
}

int cbor_map_find_nint(CBOR *c, UINT64 nint_arg) {
    UINT64 count;
    int m = cbor_head(c, &count);
    if (m != 5 || count > (UINT64)(c->len - c->pos)) {
        c->error = 1;
        return 0;
    }
    for (UINT64 i = 0; i < count && !c->error; i++) {
        UINT64 karg;
        int km = cbor_head(c, &karg);
        if (km < 0)
            return 0;
        if (km == 1 && karg == nint_arg)
            return 1;   /* cursor at value head */
        skip_payload_depth(c, km, karg, 1);
        cbor_skip_depth(c, 1);
    }
    return 0;
}

int cbor_map_find_text(CBOR *c, const char *key) {
    UINT64 count;
    int m = cbor_head(c, &count);
    if (m != 5 || count > (UINT64)(c->len - c->pos)) {
        c->error = 1;
        return 0;
    }
    UINTN klen = strlen(key);
    for (UINT64 i = 0; i < count && !c->error; i++) {
        UINT64 karg;
        int km = cbor_head(c, &karg);
        if (km < 0)
            return 0;
        if (km == 3 && karg == klen && karg <= (UINT64)(c->len - c->pos) &&
            memcmp(c->data + c->pos, key, klen) == 0) {
            c->pos += (UINTN)karg;   /* cursor at value head */
            return 1;
        }
        skip_payload_depth(c, km, karg, 1);
        cbor_skip_depth(c, 1);
    }
    return 0;
}

EFI_STATUS cbor_get_bytes(CBOR *c, UINT8 *out, UINTN out_max, UINTN *out_len) {
    UINT64 arg;
    int m = cbor_head(c, &arg);
    if (m != 2 || c->error || arg > (UINT64)(c->len - c->pos) || arg > out_max)
        return EFI_INVALID_PARAMETER;
    if (arg > 0)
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

EFI_STATUS cbor_get_bool(CBOR *c, int *val) {
    UINT64 arg;
    int m = cbor_head(c, &arg);
    if (m != 7 || c->error || (arg != 20 && arg != 21))
        return EFI_INVALID_PARAMETER;
    *val = (arg == 21) ? 1 : 0;
    return EFI_SUCCESS;
}

int cbor_array_has_uint(CBOR *c, UINT64 target) {
    UINT64 count;
    int m = cbor_head(c, &count);
    if (m != 4 || count > (UINT64)(c->len - c->pos)) {
        c->error = 1;
        return 0;
    }
    for (UINT64 i = 0; i < count && !c->error; i++) {
        UINT64 elem;
        int em = cbor_head(c, &elem);
        if (em < 0)
            return 0;
        if (em == 0 && elem == target)
            return 1;
        skip_payload_depth(c, em, elem, 1);
    }
    return 0;
}
