#include <efi.h>
#include <efilib.h>
#if __has_include(<efirng.h>)
#include <efirng.h>
#else
#include <Protocol/Rng.h>
#endif

#include <stdio.h>

#include "gkut2dec.h"

EFI_STATUS gkut2_bin2hex(UINT8 *bin, UINT64 bin_len, UINT8 *hex) {
    if (bin == NULL || hex == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    for (UINT64 i = 0; i < bin_len; i++) {
        snprintf((char *)hex + i * 2, 3, "%02x", bin[i]);
    }
    hex[2 * bin_len] = '\0';

    return EFI_SUCCESS;
}

EFI_STATUS gkut2_hex2bin(UINT8 *hex, UINT8 *bin, UINT64 *bin_len) {
    if (hex == NULL || bin == NULL || bin_len == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    *bin_len = 0;
    while (*hex) {
        UINT32 val = 0;
        for (int i = 0; i < 2; i++) {
            UINT8 ch = hex[i];
            if (ch == 0) {
                return EFI_BUFFER_TOO_SMALL;
            }
            if (ch >= 'a' && ch <= 'f') {
                ch = 10 + (ch - 'a');
            } else if (ch >= 'A' && ch <= 'F') {
                ch = 10 + (ch - 'A');
            } else if (ch >= '0' && ch <= '9') {
                ch = ch - '0';
            } else {
                return EFI_INVALID_PARAMETER;
            }
            val <<= 4;
            val |= ch;
        }
        *bin = val;
        bin++;
        hex += 2;
        *bin_len += 1;
    }

    return EFI_SUCCESS;
}

EFI_STATUS gkut2_random_bytes(UINT8 *output, UINTN length) {
    EFI_GUID guid = EFI_RNG_PROTOCOL_GUID;
    EFI_RNG_PROTOCOL *protocol;
    EFI_STATUS status;

    if (output == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    if (length == 0) {
        return EFI_SUCCESS;
    }

    status = BS->LocateProtocol(&guid, NULL, (void **)&protocol);
    if (!EFI_ERROR(status) && protocol != NULL) {
        status = protocol->GetRNG(protocol, NULL, length, output);
        if (!EFI_ERROR(status)) {
            return EFI_SUCCESS;
        }
        printf("gkut2_random_bytes - GetRNG - 0x%lX (trying TPM2_GetRandom)\n",
               (unsigned long)status);
    }

    /* Fall back to hardware TPM2 RNG (never wall-clock time). */
    status = Tpm2GetRandom((UINT16)length, output);
    if (EFI_ERROR(status)) {
        printf("gkut2_random_bytes - Tpm2GetRandom - 0x%lX\n",
               (unsigned long)status);
        explicit_bzero(output, length);
        return status;
    }

    return EFI_SUCCESS;
}
