#ifndef _HOST_BEARSSL_EC_H_
#define _HOST_BEARSSL_EC_H_

#include <stddef.h>
#include <stdint.h>

#define BR_EC_secp256r1 23

typedef struct {
    uint32_t supported_curves;
    const unsigned char *(*generator)(int curve, size_t *len);
    const unsigned char *(*order)(int curve, size_t *len);
    size_t (*xoff)(int curve, size_t *len);
    uint32_t (*mul)(unsigned char *G, size_t Glen,
                    const unsigned char *x, size_t xlen, int curve);
    size_t (*mulgen)(unsigned char *R,
                     const unsigned char *x, size_t xlen, int curve);
} br_ec_impl;

extern const br_ec_impl br_ec_p256_m31;

#endif
