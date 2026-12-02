#ifndef _HOST_SHA256_H_
#define _HOST_SHA256_H_

#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

#define SHA256_DIGEST_LENGTH 32

typedef struct {
    EVP_MD_CTX *mdctx;
} SHA256_CTX;

int SHA256_Init(SHA256_CTX *ctx);
int SHA256_Update(SHA256_CTX *ctx, const void *data, size_t len);
int SHA256_Final(unsigned char out[SHA256_DIGEST_LENGTH], SHA256_CTX *ctx);

#endif
