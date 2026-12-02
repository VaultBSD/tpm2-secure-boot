#ifndef _GKUT2_FIDO2_H_
#define _GKUT2_FIDO2_H_

#include <efi.h>
#include "gkut2flow.h"

/* FIDO2 (CTAP2 largeBlobKey) unlock factor. Releases the SAME geli_key+salt as
 * the TPM2 factor, so the kernel marker/nonce chain is unchanged. PIN-less
 * credentials only (first implementation). Returns EFI_SUCCESS and fills
 * state->geli_key + state->salt on success. */
EFI_STATUS gkut2_fido2_unlock(GKUT2_STATE *state);

/* Friendly recovery banner shown when no automatic factor succeeded. */
void gkut2_recovery_banner(void);

#endif