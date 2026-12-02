#ifndef _GKUT2_FIDO2_H_
#define _GKUT2_FIDO2_H_

#include <efi.h>
#include "gkut2flow.h"

/* FIDO2 (CTAP2 hmac-secret / largeBlobKey, with optional PIN/UV) unlock
 * factor. Releases 64 bytes into key_out: the whole geli_key in "or" mode,
 * or the FIDO2 share of a composite XOR-split key in "and" mode.
 * Also populates state->salt so the kernel marker/nonce chain is unchanged. */
EFI_STATUS gkut2_fido2_unlock(GKUT2_STATE *state, UINT8 key_out[64]);

/* Friendly recovery banner shown when unlock falls back to passphrase. */
void gkut2_recovery_banner(int require_both);

#endif
