#ifndef _HOST_RIJNDAEL_H_
#define _HOST_RIJNDAEL_H_

#include <stdint.h>

#define RIJNDAEL_MAXNR 14

int rijndaelKeySetupEnc(uint32_t rk[4 * (RIJNDAEL_MAXNR + 1)],
                        const uint8_t key[], int keybits);
void rijndaelEncrypt(const uint32_t rk[4 * (RIJNDAEL_MAXNR + 1)], int nr,
                     const uint8_t pt[16], uint8_t ct[16]);

#endif
