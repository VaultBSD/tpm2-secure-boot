/*-
 * SPDX-License-Identifier: BSD-4-Clause
 *
 * Copyright (c) 2021 Stanislaw R. Adaszewski
 * All rights reserved.
 *
 *	@(#)gkut2dec.c	13.1 (Villeneuve) 11/02/22
 */


#include <efi.h>
#include <efilib.h>
#include <efichar.h>

#include <IndustryStandard/Tpm20.h>
#include <Protocol/Tcg2Protocol.h>
#include <crypto/sha2/sha256.h>

#include "gkut2tcg.h"
#include "gkut2crypto.h"
#include "gkut2dec.h"

#pragma pack(1)

typedef struct {
    TPM2_COMMAND_HEADER   Header;
    TPMI_DH_OBJECT        KeyHandle;
    UINT32                AuthSessionSize;
    TPMS_AUTH_COMMAND     AuthSession[2];
    TPM2B_MAX_BUFFER      InData;
    TPMI_YES_NO           Decrypt;
    TPMI_ALG_SYM_MODE     Mode;
    TPM2B_IV              IvIn;
} TPM2_ENCRYPT_DECRYPT_COMMAND; /* wire order per tss2 4.1.3: inData, isDecrypt, inMode, inIv */

typedef struct {
    TPM2_RESPONSE_HEADER  Header;
    UINT32                AuthSessionSize;
    TPM2B_MAX_BUFFER      OutData;
    TPM2B_IV              IvOut;
    TPMS_AUTH_RESPONSE    AuthSession[2];
} TPM2_ENCRYPT_DECRYPT_RESPONSE;

typedef struct {
    TPM2_COMMAND_HEADER Header;
    TPMI_DH_CONTEXT SaveHandle;
} TPM2_CONTEXT_SAVE_COMMAND;

typedef struct {
    TPM2_RESPONSE_HEADER Header;
    TPMS_CONTEXT Context;
} TPM2_CONTEXT_SAVE_RESPONSE;

typedef struct {
    TPM2_COMMAND_HEADER   Header;
    TPMS_CONTEXT          Context;
} TPM2_CONTEXT_LOAD_COMMAND;

typedef struct {
    TPM2_RESPONSE_HEADER  Header;
    TPMI_DH_CONTEXT       LoadedHandle;
} TPM2_CONTEXT_LOAD_RESPONSE;

typedef struct {
    TPM2_COMMAND_HEADER     Header;
    TPMI_RH_HIERARCHY       PrimaryHandle;
    UINT32                  AuthSessionSize;
    TPMS_AUTH_COMMAND       AuthSession;
    TPM2B_SENSITIVE_CREATE  InSensitive;
    TPM2B_PUBLIC            InPublic;
    TPM2B_DATA              OutsideInfo;
    TPML_PCR_SELECTION      PcrSelection;
} TPM2_CREATE_PRIMARY_COMMAND;

typedef struct {
    TPM2_RESPONSE_HEADER    Header;
    TPM_HANDLE              ObjectHandle;
    UINT32                  AuthSessionSize;
    TPM2B_PUBLIC            OutPublic;
    TPM2B_CREATION_DATA     CreationData;
    TPM2B_DIGEST            CreationHash;
    TPMT_TK_CREATION        CreationTicket;
    TPM2B_NAME              Name;
    TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_CREATE_PRIMARY_RESPONSE;

typedef struct {
    TPM2_COMMAND_HEADER     Header;
    TPMI_DH_OBJECT          ParentHandle;
    UINT32                  AuthSessionSize;
    TPMS_AUTH_COMMAND       AuthSession;
    TPM2B_PRIVATE           InPrivate;
    TPM2B_PUBLIC            InPublic;
} TPM2_LOAD_COMMAND;

typedef struct {
    TPM2_RESPONSE_HEADER    Header;
    TPM_HANDLE              ObjectHandle;
    UINT32                  ParameterSize;
    TPM2B_NAME              Name;
    TPMS_AUTH_RESPONSE      AuthSession;
} TPM2_LOAD_RESPONSE;

#pragma pack()


EFI_STATUS Tpm2EncryptDecryptEx(
    TPMI_DH_OBJECT        KeyHandle,
    TPMS_AUTH_COMMAND     *AuthSession,
    TPMS_AUTH_COMMAND     *EncSession,
    TPMI_YES_NO           Decrypt,
    TPMI_ALG_SYM_MODE     Mode,
    TPM2B_IV              *IvIn,
    TPM2B_MAX_BUFFER      *InData,
    TPM2B_MAX_BUFFER      *OutData,
    TPM2B_IV              *OutIv,
    const UINT8           *SessionKey,
    UINTN                 SessionKeyLen,
    const TPM2B_NAME      *KeyName,
    const TPM2B_NONCE     *NonceTPMIn) {

    EFI_STATUS Status;
    TPM2_ENCRYPT_DECRYPT_COMMAND    SendBuffer;
    TPM2_ENCRYPT_DECRYPT_RESPONSE   RecvBuffer;
    UINT8  param_buf[sizeof(TPM2B_MAX_BUFFER) + 1 + sizeof(UINT16) + sizeof(TPM2B_IV)];
    UINT8  cpHash[32];
    UINT8  hmac_in[32 + sizeof(TPMU_HA) + sizeof(TPMU_HA) + 1];
    UINT8  cfb[32];
    UINT32 SendBufferSize;
    UINT32 RecvBufferSize;
    UINT8 *Buffer;
    UINT8 *P;
    TPM_RC ResponseCode;
    UINT32 SessionInfoSize;
    UINT32 paramLen;

    memset(&SendBuffer, 0, sizeof(SendBuffer));
    memset(&RecvBuffer, 0, sizeof(RecvBuffer));

    if (InData == NULL || IvIn == NULL || OutData == NULL || OutIv == NULL ||
        InData->size > sizeof(InData->buffer) || IvIn->size > sizeof(IvIn->buffer)) {
        return EFI_INVALID_PARAMETER;
    }

    SendBuffer.Header.tag = SwapBytes16(TPM_ST_SESSIONS);
    SendBuffer.Header.commandCode = SwapBytes32(TPM_CC_EncryptDecrypt2); /* 0x164 uses TPMT_IV; this cmd is the TPM2B_IV layout = EncryptDecrypt2 */

    SendBuffer.KeyHandle = SwapBytes32(KeyHandle);

    /* Marshal command parameters first so cpHash can cover them when salted. */
    P = param_buf;
    WriteUnaligned16((UINT16 *)P, SwapBytes16(InData->size));
    P += sizeof(UINT16);
    memcpy(P, &InData->buffer[0], InData->size);
    P += InData->size;

    /* TPM2_CC_EncryptDecrypt2 wire order (tss2 4.1.3):
       inData, isDecrypt, inMode, inIv -- NOT inData, inIv, inMode, isDecrypt */
    *P = Decrypt;
    P++;

    WriteUnaligned16((UINT16 *)P, SwapBytes16(Mode));
    P += sizeof(UINT16);

    WriteUnaligned16((UINT16 *)P, SwapBytes16(IvIn->size));
    P += sizeof(UINT16);
    memcpy(P, &IvIn->buffer[0], IvIn->size);
    P += IvIn->size;
    paramLen = (UINT32)(P - param_buf);

    if (SessionKey != NULL && SessionKeyLen > 0) {
        TPMS_AUTH_COMMAND *HmacSess = (EncSession != NULL) ? EncSession : AuthSession;
        SHA256_CTX sha;
        UINT8 cc_be[4];
        UINTN hmac_len = 0;

        if (HmacSess == NULL || KeyName == NULL || NonceTPMIn == NULL) {
            Status = EFI_INVALID_PARAMETER;
            goto Done;
        }
        cc_be[0] = (UINT8)(TPM_CC_EncryptDecrypt2 >> 24);
        cc_be[1] = (UINT8)(TPM_CC_EncryptDecrypt2 >> 16);
        cc_be[2] = (UINT8)(TPM_CC_EncryptDecrypt2 >> 8);
        cc_be[3] = (UINT8)TPM_CC_EncryptDecrypt2;

        SHA256_Init(&sha);
        SHA256_Update(&sha, cc_be, sizeof(cc_be));
        SHA256_Update(&sha, KeyName->name, KeyName->size);
        SHA256_Update(&sha, param_buf, paramLen);
        SHA256_Final(cpHash, &sha);
        explicit_bzero(&sha, sizeof(sha));

        memcpy(hmac_in + hmac_len, cpHash, sizeof(cpHash));
        hmac_len += sizeof(cpHash);
        memcpy(hmac_in + hmac_len, HmacSess->nonce.buffer, HmacSess->nonce.size);
        hmac_len += HmacSess->nonce.size;
        memcpy(hmac_in + hmac_len, NonceTPMIn->buffer, NonceTPMIn->size);
        hmac_len += NonceTPMIn->size;
        hmac_in[hmac_len++] = *(UINT8 *)&HmacSess->sessionAttributes;

        gkut2_hmac_sha256(SessionKey, SessionKeyLen, hmac_in, hmac_len,
                          HmacSess->hmac.buffer);
        HmacSess->hmac.size = 32;
    }

    Buffer = (UINT8 *)&SendBuffer.AuthSession[0];
    SessionInfoSize = CopyAuthSessionCommand(AuthSession, Buffer);
    Buffer += SessionInfoSize;
    if (EncSession != NULL) {
        UINT32 EncInfoSize = CopyAuthSessionCommand(EncSession, Buffer);
        Buffer += EncInfoSize;
        SessionInfoSize += EncInfoSize;
    }
    SendBuffer.AuthSessionSize = SwapBytes32(SessionInfoSize);

    if ((UINTN)(Buffer - (UINT8 *)&SendBuffer) + paramLen > sizeof(SendBuffer)) {
        Status = EFI_BUFFER_TOO_SMALL;
        goto Done;
    }
    memcpy(Buffer, param_buf, paramLen);
    Buffer += paramLen;

	SendBufferSize = (UINT32)(Buffer - (UINT8 *)&SendBuffer);
	SendBuffer.Header.paramSize = SwapBytes32(SendBufferSize);

	RecvBufferSize = sizeof(RecvBuffer);
	Status = Tpm2SubmitCommand(SendBufferSize, (UINT8 *)&SendBuffer, &RecvBufferSize, (UINT8 *)&RecvBuffer);
	if (EFI_ERROR(Status)) {
		goto Done;
	}

	if (RecvBufferSize < sizeof(TPM2_RESPONSE_HEADER)) {
		printf("Tpm2EncryptDecrypt - RecvBufferSize Error - %x\n", RecvBufferSize);
		Status = EFI_DEVICE_ERROR;
		goto Done;
	}
	ResponseCode = SwapBytes32(RecvBuffer.Header.responseCode);
	if (ResponseCode != TPM_RC_SUCCESS) {
		printf("Tpm2EncryptDecrypt - responseCode - %x\n", ResponseCode);
        Status = EFI_DEVICE_ERROR;
        goto Done;
	}

    if (RecvBufferSize < sizeof(TPM2_RESPONSE_HEADER) + sizeof(UINT32)) {
        printf("Tpm2EncryptDecrypt - missing parameterSize\n");
        Status = EFI_DEVICE_ERROR;
        goto Done;
    }

    Buffer = (UINT8 *)&RecvBuffer.AuthSessionSize;
    UINT32 paramSize = SwapBytes32(ReadUnaligned32((UINT32 *)Buffer));
    Buffer += sizeof(UINT32);
    UINT8 *respParamStart = Buffer;
    UINT32 avail = RecvBufferSize - (UINT32)(respParamStart - (UINT8 *)&RecvBuffer);
    if (paramSize > avail || paramSize < sizeof(UINT16)) {
        printf("Tpm2EncryptDecrypt - invalid parameterSize %u (avail %u)\n", paramSize, avail);
        Status = EFI_DEVICE_ERROR;
        goto Done;
    }

    OutData->size = SwapBytes16(ReadUnaligned16((UINT16 *)Buffer));
    Buffer += sizeof(UINT16);
    if (OutData->size > MAX_DIGEST_BUFFER ||
        (UINT32)(Buffer - respParamStart) + OutData->size > paramSize) {
		printf("Tpm2EncryptDecrypt - OutData->size error %x\n", OutData->size);
		Status = EFI_DEVICE_ERROR;
		goto Done;
    }
    memcpy(&OutData->buffer[0], Buffer, OutData->size);
    Buffer += OutData->size;

    if ((UINT32)(Buffer - respParamStart) + sizeof(UINT16) > paramSize) {
        printf("Tpm2EncryptDecrypt - missing OutIv size\n");
        Status = EFI_DEVICE_ERROR;
        goto Done;
    }
    OutIv->size = SwapBytes16(ReadUnaligned16((UINT16 *)Buffer));
    Buffer += sizeof(UINT16);
    if (OutIv->size > MAX_SYM_BLOCK_SIZE ||
        (UINT32)(Buffer - respParamStart) + OutIv->size > paramSize) {
		printf("Tpm2EncryptDecrypt - OutIv->size error %x\n", OutIv->size);
		Status = EFI_DEVICE_ERROR;
		goto Done;
    }
    memcpy(&OutIv->buffer[0], Buffer, OutIv->size);

    TPMS_AUTH_COMMAND *EncSess = (EncSession != NULL) ? EncSession : AuthSession;
    if (SessionKey != NULL && SessionKeyLen > 0 &&
        EncSess != NULL && EncSess->sessionAttributes.encrypt) {
        UINT8 *authResp = respParamStart + paramSize;
        UINT8 *respEnd = (UINT8 *)&RecvBuffer + RecvBufferSize;
        if (EncSession != NULL) {
            /* Skip Session 1 (AuthSession) TPMS_AUTH_RESPONSE. */
            if (authResp + sizeof(UINT16) > respEnd) {
                Status = EFI_DEVICE_ERROR;
                goto Done;
            }
            UINT16 n1 = SwapBytes16(ReadUnaligned16((UINT16 *)authResp));
            authResp += sizeof(UINT16);
            if (n1 > sizeof(TPMU_HA) || authResp + n1 + 1 + sizeof(UINT16) > respEnd) {
                Status = EFI_DEVICE_ERROR;
                goto Done;
            }
            authResp += n1 + 1; /* nonce + sessionAttributes */
            UINT16 h1 = SwapBytes16(ReadUnaligned16((UINT16 *)authResp));
            authResp += sizeof(UINT16);
            if (h1 > sizeof(TPMU_HA) || authResp + h1 > respEnd) {
                Status = EFI_DEVICE_ERROR;
                goto Done;
            }
            authResp += h1;
        }
        if (authResp + sizeof(UINT16) > respEnd) {
            Status = EFI_DEVICE_ERROR;
            goto Done;
        }
        UINT16 nonceTpmLen = SwapBytes16(ReadUnaligned16((UINT16 *)authResp));
        authResp += sizeof(UINT16);
        if (nonceTpmLen > sizeof(TPMU_HA) || authResp + nonceTpmLen > respEnd) {
            Status = EFI_DEVICE_ERROR;
            goto Done;
        }
        gkut2_kdfa_sha256(SessionKey, SessionKeyLen, "CFB",
                          authResp, nonceTpmLen,
                          EncSess->nonce.buffer, EncSess->nonce.size,
                          256, cfb);
        gkut2_aes128_cfb_decrypt(cfb, cfb + 16, &OutData->buffer[0], OutData->size);
    }

Done:
	explicit_bzero(&SendBuffer, sizeof(SendBuffer));
	explicit_bzero(&RecvBuffer, sizeof(RecvBuffer));
	explicit_bzero(param_buf, sizeof(param_buf));
	explicit_bzero(cpHash, sizeof(cpHash));
	explicit_bzero(hmac_in, sizeof(hmac_in));
	explicit_bzero(cfb, sizeof(cfb));

	return Status;
}

EFI_STATUS Tpm2EncryptDecrypt(
    TPMI_DH_OBJECT        KeyHandle,
    TPMS_AUTH_COMMAND     *AuthSession,
    TPMI_YES_NO           Decrypt,
    TPMI_ALG_SYM_MODE     Mode,
    TPM2B_IV              *IvIn,
    TPM2B_MAX_BUFFER      *InData,
    TPM2B_MAX_BUFFER      *OutData,
    TPM2B_IV              *OutIv) {

    return Tpm2EncryptDecryptEx(KeyHandle, AuthSession, NULL, Decrypt, Mode,
                                IvIn, InData, OutData, OutIv,
                                NULL, 0, NULL, NULL);
}

EFI_STATUS Tpm2FlushContext(TPMI_DH_CONTEXT FlushHandle) {
    UINT8 SendBuffer[sizeof(TPM2_COMMAND_HEADER) + sizeof(UINT32)];
    UINT8 RecvBuffer[sizeof(TPM2_RESPONSE_HEADER)];
    UINT32 RecvBufferSize = sizeof(RecvBuffer);
    TPM2_COMMAND_HEADER *Hdr = (TPM2_COMMAND_HEADER *)SendBuffer;
    TPM_RC ResponseCode;
    EFI_STATUS Status;

    Hdr->tag = SwapBytes16(TPM_ST_NO_SESSIONS);
    Hdr->paramSize = SwapBytes32(sizeof(SendBuffer));
    Hdr->commandCode = SwapBytes32(TPM_CC_FlushContext);
    WriteUnaligned32((UINT32 *)(SendBuffer + sizeof(TPM2_COMMAND_HEADER)),
                     SwapBytes32(FlushHandle));

    Status = Tpm2SubmitCommand(sizeof(SendBuffer), SendBuffer,
                               &RecvBufferSize, RecvBuffer);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (RecvBufferSize < sizeof(TPM2_RESPONSE_HEADER)) {
        return EFI_DEVICE_ERROR;
    }
    ResponseCode = SwapBytes32(((TPM2_RESPONSE_HEADER *)RecvBuffer)->responseCode);
    if (ResponseCode != TPM_RC_SUCCESS) {
        return EFI_DEVICE_ERROR;
    }
    return EFI_SUCCESS;
}

EFI_STATUS Tpm2GetRandom(UINT16 BytesRequested, UINT8 *Buffer) {
    UINT8 SendBuffer[sizeof(TPM2_COMMAND_HEADER) + sizeof(UINT16)];
    UINT8 RecvBuffer[sizeof(TPM2_RESPONSE_HEADER) + sizeof(UINT16) + 64];
    UINT16 got = 0;

    if (Buffer == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    if (BytesRequested == 0) {
        return EFI_SUCCESS;
    }

    for (int iter = 0; iter < 8 && got < BytesRequested; iter++) {
        UINT16 want = BytesRequested - got;
        if (want > 32) {
            want = 32;
        }
        TPM2_COMMAND_HEADER *Hdr = (TPM2_COMMAND_HEADER *)SendBuffer;
        Hdr->tag = SwapBytes16(TPM_ST_NO_SESSIONS);
        Hdr->paramSize = SwapBytes32(sizeof(SendBuffer));
        Hdr->commandCode = SwapBytes32(TPM_CC_GetRandom);
        WriteUnaligned16((UINT16 *)(SendBuffer + sizeof(TPM2_COMMAND_HEADER)),
                         SwapBytes16(want));

        UINT32 RecvSize = sizeof(RecvBuffer);
        EFI_STATUS Status = Tpm2SubmitCommand(sizeof(SendBuffer), SendBuffer,
                                              &RecvSize, RecvBuffer);
        if (EFI_ERROR(Status)) {
            explicit_bzero(RecvBuffer, sizeof(RecvBuffer));
            return Status;
        }
        if (RecvSize < sizeof(TPM2_RESPONSE_HEADER) + sizeof(UINT16)) {
            explicit_bzero(RecvBuffer, sizeof(RecvBuffer));
            return EFI_DEVICE_ERROR;
        }
        TPM_RC rc = SwapBytes32(((TPM2_RESPONSE_HEADER *)RecvBuffer)->responseCode);
        if (rc != TPM_RC_SUCCESS) {
            explicit_bzero(RecvBuffer, sizeof(RecvBuffer));
            return EFI_DEVICE_ERROR;
        }
        UINT16 sz = SwapBytes16(ReadUnaligned16((UINT16 *)(RecvBuffer + sizeof(TPM2_RESPONSE_HEADER))));
        if (sz == 0 || sz > 64 ||
            sizeof(TPM2_RESPONSE_HEADER) + sizeof(UINT16) + sz > RecvSize) {
            explicit_bzero(RecvBuffer, sizeof(RecvBuffer));
            return EFI_DEVICE_ERROR;
        }
        if (sz > BytesRequested - got) {
            sz = BytesRequested - got;
        }
        memcpy(Buffer + got, RecvBuffer + sizeof(TPM2_RESPONSE_HEADER) + sizeof(UINT16), sz);
        got += sz;
    }

    explicit_bzero(RecvBuffer, sizeof(RecvBuffer));
    return (got == BytesRequested) ? EFI_SUCCESS : EFI_DEVICE_ERROR;
}

static int read_be16(const UINT8 **p, const UINT8 *end, UINT16 *out) {
    if (*p + 2 > end) {
        return 0;
    }
    *out = SwapBytes16(ReadUnaligned16((const UINT16 *)(*p)));
    *p += 2;
    return 1;
}

static int skip_scheme_or_kdf(const UINT8 **p, const UINT8 *end, int is_ecc_scheme) {
    UINT16 alg;
    if (!read_be16(p, end, &alg)) {
        return 0;
    }
    if (alg == TPM_ALG_NULL) {
        return 1;
    }
    /* All non-NULL ECC/KDF schemes carry a 2-byte hashAlg. */
    if (*p + 2 > end) {
        return 0;
    }
    *p += 2;
    /* TPM_ALG_ECDAA (0x001A) carries an additional 2-byte count. */
    if (is_ecc_scheme && alg == 0x001A) {
        if (*p + 2 > end) {
            return 0;
        }
        *p += 2;
    }
    return 1;
}

EFI_STATUS Tpm2ReadPublicEccP256(TPM_HANDLE ObjectHandle,
    UINT8 PubX[32], UINT8 PubY[32], int *IsEccP256) {

    UINT8 SendBuffer[sizeof(TPM2_COMMAND_HEADER) + sizeof(UINT32)];
    UINT8 RecvBuffer[1024];
    UINT32 RecvBufferSize = sizeof(RecvBuffer);
    TPM2_COMMAND_HEADER *Hdr = (TPM2_COMMAND_HEADER *)SendBuffer;
    EFI_STATUS Status;

    if (IsEccP256 == NULL || PubX == NULL || PubY == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    *IsEccP256 = 0;

    Hdr->tag = SwapBytes16(TPM_ST_NO_SESSIONS);
    Hdr->paramSize = SwapBytes32(sizeof(SendBuffer));
    Hdr->commandCode = SwapBytes32(TPM_CC_ReadPublic);
    WriteUnaligned32((UINT32 *)(SendBuffer + sizeof(TPM2_COMMAND_HEADER)),
                     SwapBytes32(ObjectHandle));

    Status = Tpm2SubmitCommand(sizeof(SendBuffer), SendBuffer,
                               &RecvBufferSize, RecvBuffer);
    if (EFI_ERROR(Status)) {
        return Status;
    }
    if (RecvBufferSize < sizeof(TPM2_RESPONSE_HEADER) + 2) {
        return EFI_DEVICE_ERROR;
    }
    TPM_RC rc = SwapBytes32(((TPM2_RESPONSE_HEADER *)RecvBuffer)->responseCode);
    if (rc != TPM_RC_SUCCESS) {
        printf("Tpm2ReadPublic - responseCode - %x\n", rc);
        return EFI_DEVICE_ERROR;
    }

    const UINT8 *p = RecvBuffer + sizeof(TPM2_RESPONSE_HEADER);
    const UINT8 *respEnd = RecvBuffer + RecvBufferSize;
    UINT16 outPublicSize;
    if (!read_be16(&p, respEnd, &outPublicSize) ||
        outPublicSize > (UINTN)(respEnd - p)) {
        return EFI_DEVICE_ERROR;
    }
    const UINT8 *pubEnd = p + outPublicSize;

    UINT16 type, nameAlg, authPolicySize, symAlg, curveId, xSize, ySize;
    if (!read_be16(&p, pubEnd, &type) ||
        !read_be16(&p, pubEnd, &nameAlg)) {
        return EFI_DEVICE_ERROR;
    }
    if (p + 4 > pubEnd) { /* objectAttributes */
        return EFI_DEVICE_ERROR;
    }
    p += 4;
    if (!read_be16(&p, pubEnd, &authPolicySize) ||
        authPolicySize > (UINTN)(pubEnd - p)) {
        return EFI_DEVICE_ERROR;
    }
    p += authPolicySize;

    if (type != TPM_ALG_ECC) {
        *IsEccP256 = 0;
        return EFI_SUCCESS;
    }

    /* TPMS_ECC_PARMS: symmetric, scheme, curveID, kdf */
    if (!read_be16(&p, pubEnd, &symAlg)) {
        return EFI_DEVICE_ERROR;
    }
    if (symAlg != TPM_ALG_NULL) {
        /* AES/SM4/CAMELLIA/SYMCIPHER/XOR all carry two 16-bit fields. */
        if (p + 4 > pubEnd) {
            return EFI_DEVICE_ERROR;
        }
        p += 4;
    }
    if (!skip_scheme_or_kdf(&p, pubEnd, 1)) {
        return EFI_DEVICE_ERROR;
    }
    if (!read_be16(&p, pubEnd, &curveId)) {
        return EFI_DEVICE_ERROR;
    }
    if (!skip_scheme_or_kdf(&p, pubEnd, 0)) {
        return EFI_DEVICE_ERROR;
    }

    if (curveId != TPM_ECC_NIST_P256) {
        *IsEccP256 = 0;
        return EFI_SUCCESS;
    }

    /* unique.ecc: TPMS_ECC_POINT (x, y) */
    if (!read_be16(&p, pubEnd, &xSize) || xSize != 32 || p + 32 > pubEnd) {
        return EFI_DEVICE_ERROR;
    }
    memcpy(PubX, p, 32);
    p += 32;

    if (!read_be16(&p, pubEnd, &ySize) || ySize != 32 || p + 32 > pubEnd) {
        explicit_bzero(PubX, 32);
        return EFI_DEVICE_ERROR;
    }
    memcpy(PubY, p, 32);

    *IsEccP256 = 1;
    return EFI_SUCCESS;
}


EFI_STATUS Tpm2ContextSave(TPMI_DH_CONTEXT SaveHandle, TPMS_CONTEXT *Context) {
    EFI_STATUS Status;
    TPM2_CONTEXT_SAVE_COMMAND SendBuffer;
    TPM2_CONTEXT_SAVE_RESPONSE RecvBuffer;
    UINT8 *Buffer;
    UINT32 SendBufferSize;
    UINT32 RecvBufferSize;
    TPM_RC ResponseCode;

    SendBuffer.Header.tag = SwapBytes16(TPM_ST_NO_SESSIONS);
    SendBuffer.Header.commandCode = SwapBytes32(TPM_CC_ContextSave);

    SendBuffer.SaveHandle = SwapBytes32(SaveHandle);

    SendBufferSize = sizeof(SendBuffer);
    SendBuffer.Header.paramSize = SwapBytes32(SendBufferSize);
	
    RecvBufferSize = sizeof (RecvBuffer);
	Status = Tpm2SubmitCommand (SendBufferSize, (UINT8 *)&SendBuffer, &RecvBufferSize, (UINT8 *)&RecvBuffer);
	if (EFI_ERROR (Status)) {
		return Status;
	}

	if (RecvBufferSize < sizeof (TPM2_RESPONSE_HEADER)) {
		printf("Tpm2ContextSave - RecvBufferSize Error - %x\n", RecvBufferSize);
		return EFI_DEVICE_ERROR;
	}
	ResponseCode = SwapBytes32(RecvBuffer.Header.responseCode);
	if (ResponseCode != TPM_RC_SUCCESS) {
		printf("Tpm2ContextSave - responseCode - %x\n", ResponseCode);
        return EFI_DEVICE_ERROR;
	}

    Context->sequence = SwapBytes64(RecvBuffer.Context.sequence);
    Context->savedHandle = SwapBytes32(RecvBuffer.Context.savedHandle);
    Context->hierarchy = SwapBytes32(RecvBuffer.Context.hierarchy);
    Context->contextBlob.size = SwapBytes16(RecvBuffer.Context.contextBlob.size);
    memcpy(&Context->contextBlob.buffer[0],
        &RecvBuffer.Context.contextBlob.buffer[0], 
        Context->contextBlob.size);

    return EFI_SUCCESS;
}


EFI_STATUS Tpm2ContextLoad(UINT64 Sequence, TPMI_DH_CONTEXT SavedHandle, TPMI_RH_HIERARCHY Hierarchy,
    TPM2B_CONTEXT_DATA *ContextBlob, TPMI_DH_CONTEXT *LoadedHandle) {

    EFI_STATUS Status;
    TPM2_CONTEXT_LOAD_COMMAND SendBuffer;
    TPM2_CONTEXT_LOAD_RESPONSE RecvBuffer;
    UINT8 *Buffer;
    UINT32 SendBufferSize;
    UINT32 RecvBufferSize;
    TPM_RC ResponseCode;

    SendBuffer.Header.tag = SwapBytes16(TPM_ST_NO_SESSIONS);
    SendBuffer.Header.commandCode = SwapBytes32(TPM_CC_ContextLoad);

    SendBuffer.Context.sequence = SwapBytes64(Sequence);
    SendBuffer.Context.savedHandle = SwapBytes32(SavedHandle);
    SendBuffer.Context.hierarchy = SwapBytes32(Hierarchy);
    SendBuffer.Context.contextBlob.size = SwapBytes16(ContextBlob->size);
    Buffer = (UINT8*) &SendBuffer.Context.contextBlob.buffer[0];
    memcpy(Buffer, &ContextBlob->buffer[0], ContextBlob->size);
    Buffer += ContextBlob->size;

    SendBufferSize = (UINT32)(Buffer - (UINT8*) &SendBuffer);
    SendBuffer.Header.paramSize = SwapBytes32(SendBufferSize);
    printf("SendBufferSize: %d\n", SendBufferSize);
    printf("ContextBlob->size: %d\n", ContextBlob->size);
	
    RecvBufferSize = sizeof (RecvBuffer);
	Status = Tpm2SubmitCommand (SendBufferSize, (UINT8 *)&SendBuffer, &RecvBufferSize, (UINT8 *)&RecvBuffer);
	if (EFI_ERROR (Status)) {
		return Status;
	}

	if (RecvBufferSize < sizeof (TPM2_RESPONSE_HEADER)) {
		printf("Tpm2ContextLoad - RecvBufferSize Error - %x\n", RecvBufferSize);
		return EFI_DEVICE_ERROR;
	}
	ResponseCode = SwapBytes32(RecvBuffer.Header.responseCode);
	if (ResponseCode != TPM_RC_SUCCESS) {
		printf("Tpm2ContextLoad - responseCode - %x\n", ResponseCode);
        return EFI_DEVICE_ERROR;
	}

    *LoadedHandle = SwapBytes32(RecvBuffer.LoadedHandle);

    return EFI_SUCCESS;
}


EFI_STATUS Tpm2CreatePrimary_Preamble(TPMI_RH_HIERARCHY PrimaryHandle, TPMS_AUTH_COMMAND *AuthSession,
    TPM2B_SENSITIVE_CREATE *InSensitive, UINT8 **BufferInOut) {

    UINT8 *Buffer = *BufferInOut;

    UINT32 SessionInfoSize;
    
    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(TPM_ST_SESSIONS));
    Buffer += sizeof(UINT16);
    Buffer += sizeof(UINT32); // skip paramSize for now
    WriteUnaligned32((UINT32*) Buffer, SwapBytes32(TPM_CC_CreatePrimary));
    Buffer += sizeof(UINT32);

    WriteUnaligned32((UINT32*) Buffer, SwapBytes32(PrimaryHandle));
    Buffer += sizeof(UINT32);

    UINT8 *AuthSessionSize = Buffer;
    Buffer += sizeof(UINT32);
    SessionInfoSize = CopyAuthSessionCommand(AuthSession, Buffer);
    Buffer += SessionInfoSize;
    WriteUnaligned32((UINT32*) AuthSessionSize, SwapBytes32(SessionInfoSize));

    // SendBuffer.InSensitive.size == ??
    UINT8 *SensitiveSize = Buffer; // do not write it yet because we don't know it
    Buffer += sizeof(UINT16);
    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(InSensitive->sensitive.userAuth.size));
    Buffer += sizeof(UINT16);
    memcpy(Buffer, &InSensitive->sensitive.userAuth.buffer[0], InSensitive->sensitive.userAuth.size);
    Buffer += InSensitive->sensitive.userAuth.size;
    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(InSensitive->sensitive.data.size));
    Buffer += sizeof(UINT16);
    memcpy(Buffer, &InSensitive->sensitive.data.buffer[0], InSensitive->sensitive.data.size);
    Buffer += InSensitive->sensitive.data.size;
    WriteUnaligned16((UINT16*) SensitiveSize, SwapBytes16( (UINT16)( Buffer - (UINT8*) SensitiveSize - 2  ) ) ); // write it here

    *BufferInOut = Buffer;

    return EFI_SUCCESS;
}

EFI_STATUS Tpm2CreatePrimary(TPMI_RH_HIERARCHY PrimaryHandle, TPMS_AUTH_COMMAND *AuthSession, // in
    TPM2B_SENSITIVE_CREATE *InSensitive, // in
    TPM2B_PUBLIC *InPublic, TPM2B_DATA *OutsideInfo, TPML_PCR_SELECTION PcrSelection, // in
    TPM_HANDLE *ObjectHandle, TPM2B_PUBLIC *OutPublic, TPM2B_CREATION_DATA *CreationData, // out
    TPM2B_DIGEST *CreationHash, TPMT_TK_CREATION *CreationTicket, TPM2B_NAME *Name) { // out

    EFI_STATUS Status;
    TPM2_CREATE_PRIMARY_COMMAND SendBuffer;
    TPM2_CREATE_PRIMARY_RESPONSE RecvBuffer;
    UINT8 *Buffer;
    UINT32 SendBufferSize;
    UINT32 RecvBufferSize;
    TPM_RC ResponseCode;
    UINT32 SessionInfoSize;

    SendBuffer.Header.tag = SwapBytes16(TPM_ST_SESSIONS);
    SendBuffer.Header.commandCode = SwapBytes32(TPM_CC_CreatePrimary);

    SendBuffer.PrimaryHandle = PrimaryHandle;

    Buffer = (UINT8*) &SendBuffer.AuthSession;
    SessionInfoSize = CopyAuthSessionCommand(AuthSession, Buffer);
    Buffer += SessionInfoSize;
    SendBuffer.AuthSessionSize = SwapBytes32(SessionInfoSize);

    // SendBuffer.InSensitive.size == ??
    UINT16 *SensitiveSize = (UINT16*) Buffer;
    Buffer += sizeof(UINT16);
    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(InSensitive->sensitive.userAuth.size));
    Buffer += sizeof(UINT16);
    memcpy(Buffer, &InSensitive->sensitive.userAuth.buffer[0], InSensitive->sensitive.userAuth.size);
    Buffer += InSensitive->sensitive.userAuth.size;
    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(InSensitive->sensitive.data.size));
    Buffer += sizeof(UINT16);
    memcpy(Buffer, &InSensitive->sensitive.data.buffer[0], InSensitive->sensitive.data.size);
    Buffer += InSensitive->sensitive.data.size;
    WriteUnaligned16(SensitiveSize, SwapBytes16( (UINT16)( Buffer - (UINT8*) SensitiveSize - 2  ) ) );
    
    // SendBuffer.InPublic.size == ??
    UINT16 *PublicSize = (UINT16*) Buffer;
    Buffer += sizeof(UINT16);
    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(InPublic->publicArea.type));
    Buffer += sizeof(UINT16);
    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(InPublic->publicArea.nameAlg));
    Buffer += sizeof(UINT16);
    WriteUnaligned32((UINT32*) Buffer, SwapBytes32(*(UINT32*)&InPublic->publicArea.objectAttributes));
    Buffer += sizeof(UINT32);
    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(InPublic->publicArea.authPolicy.size));
    Buffer += sizeof(UINT16);
    memcpy(Buffer, &InPublic->publicArea.authPolicy.buffer[0], InPublic->publicArea.authPolicy.size);
    Buffer += InPublic->publicArea.authPolicy.size;
    // WriteUnaligned16(InPublic.TPMU_PUBLIC_PARAMS)

    return EFI_NOT_READY;
}

void Uint32ToObjectAttributes(UINT32 AttrIn, TPMA_OBJECT *AttrOut) {
    AttrOut->reserved1 = (AttrIn & 0x1); AttrIn >>= 1;
    AttrOut->fixedTPM = (AttrIn & 0x1); AttrIn >>= 1;
    AttrOut->stClear = (AttrIn & 0x1); AttrIn >>= 1;
    AttrOut->reserved4 = (AttrIn & 0x1); AttrIn >>= 1;
    AttrOut->fixedParent = (AttrIn & 0x1); AttrIn >>= 1;
    AttrOut->sensitiveDataOrigin = (AttrIn & 0x1); AttrIn >>= 1;
    AttrOut->userWithAuth = (AttrIn & 0x1); AttrIn >>= 1;
    AttrOut->adminWithPolicy = (AttrIn & 0x1); AttrIn >>= 1;
    AttrOut->reserved8_9 = (AttrIn & 0x3); AttrIn >>= 2;
    AttrOut->noDA = (AttrIn & 0x1); AttrIn >>= 1;
    AttrOut->encryptedDuplication = (AttrIn & 0x1); AttrIn >>= 1;
    AttrOut->reserved12_15 = (AttrIn & 0xF); AttrIn >>= 4;
    AttrOut->restricted = (AttrIn & 0x1); AttrIn >>= 1;
    AttrOut->decrypt = (AttrIn & 0x1); AttrIn >>= 1;
    AttrOut->sign = (AttrIn & 0x1); AttrIn >>= 1;
    AttrOut->reserved19_31 = (AttrIn & 0xd); AttrIn >>= 13;
}

EFI_STATUS DecodePublicParamsAndId_Aes(UINT8 **BufferInOut, TPM2B_PUBLIC *OutPublic) {
    UINT8 *Buffer = *BufferInOut;

    /*memcpy(&OutPublic->publicArea.parameters,
        Buffer,
        sizeof(TPMU_PUBLIC_PARMS));
    Buffer += sizeof(TPMU_PUBLIC_PARMS);*/

    TPMT_SYM_DEF_OBJECT *symDef = (TPMT_SYM_DEF_OBJECT*) Buffer;
    Buffer += sizeof(TPMT_SYM_DEF_OBJECT);
    OutPublic->publicArea.parameters.symDetail.algorithm = SwapBytes16(symDef->algorithm);
    OutPublic->publicArea.parameters.symDetail.keyBits.aes = SwapBytes16(symDef->keyBits.aes);
    OutPublic->publicArea.parameters.symDetail.mode.aes = SwapBytes16(symDef->mode.aes);

    OutPublic->publicArea.unique.sym.size = SwapBytes16(ReadUnaligned16((UINT16*) Buffer));
    Buffer += sizeof(UINT16);
    memcpy(&OutPublic->publicArea.unique.sym.buffer[0], Buffer, OutPublic->publicArea.unique.sym.size);
    Buffer += OutPublic->publicArea.unique.sym.size;

    *BufferInOut = Buffer;

    return EFI_SUCCESS;
}

EFI_STATUS DecodePublicParamsAndId_Nop(UINT8 **BufferInOut, TPM2B_PUBLIC *OutPublic) {
    return EFI_SUCCESS;
}

EFI_STATUS Tpm2CreatePrimary_Epilogue(TPM2B_DATA *OutsideInfo, TPML_PCR_SELECTION *PcrSelection, // in
    TPM_HANDLE *ObjectHandle, TPM2B_PUBLIC *OutPublic, TPM2B_CREATION_DATA *CreationData, // out
    TPM2B_DIGEST *CreationHash, TPMT_TK_CREATION *CreationTicket, TPM2B_NAME *Name, // out
    UINT8 *BufferStart, UINT8* BufferCur, // state
    EFI_STATUS(*DecodePublicParamsAndId_Callback)(UINT8**, TPM2B_PUBLIC*)) { // callback

    UINT8 *Buffer = BufferCur;

    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(OutsideInfo->size));
    Buffer += sizeof(UINT16);
    memcpy(Buffer, &OutsideInfo->buffer[0], OutsideInfo->size);
    Buffer += OutsideInfo->size;

    WriteUnaligned32((UINT32*) Buffer, SwapBytes32(PcrSelection->count));
    Buffer += sizeof(UINT32);
    for (int i = 0; i < PcrSelection->count; i++) {
        WriteUnaligned16((UINT16*) Buffer, SwapBytes16(PcrSelection->pcrSelections[i].hash));
        Buffer += sizeof(UINT16);
        *Buffer = PcrSelection->pcrSelections[i].sizeofSelect;
        Buffer += sizeof(UINT8);
        memcpy(Buffer, &PcrSelection->pcrSelections[i].pcrSelect[0],
            PcrSelection->pcrSelections[i].sizeofSelect);
        Buffer += PcrSelection->pcrSelections[i].sizeofSelect;
    }

    UINT32 SendBufferSize;
    SendBufferSize = (UINT32)(Buffer - BufferStart);
    WriteUnaligned32((UINT32*)(BufferStart + sizeof(UINT16)), SwapBytes32(SendBufferSize));

    EFI_STATUS Status;
    TPM2_CREATE_PRIMARY_RESPONSE ResponseBuffer = {};
    UINT32 ResponseBufferSize;

    ResponseBufferSize = sizeof(ResponseBuffer);
    Status = Tpm2SubmitCommand(SendBufferSize, BufferStart, &ResponseBufferSize, (UINT8*) &ResponseBuffer);
    if (EFI_ERROR(Status)) {
        return Status;
    }

    // TODO: write out output
	if (ResponseBufferSize < sizeof (TPM2_RESPONSE_HEADER)) {
		printf("Tpm2CreatePrimary_Epilogue - RecvBufferSize Error - %x\n", ResponseBufferSize);
		return EFI_DEVICE_ERROR;
	}
	TPM_RC ResponseCode;
    ResponseCode = SwapBytes32(ResponseBuffer.Header.responseCode);
	if (ResponseCode != TPM_RC_SUCCESS) {
		printf("Tpm2CreatePrimary_Epilogue - responseCode - %x\n", ResponseCode);
        return EFI_DEVICE_ERROR;
	}

    *ObjectHandle = SwapBytes32(ResponseBuffer.ObjectHandle);
    OutPublic->size = SwapBytes16(ResponseBuffer.OutPublic.size);
    memcpy(&OutPublic->publicArea, &ResponseBuffer.OutPublic.publicArea, OutPublic->size); // TODO: decode
    OutPublic->publicArea.type = SwapBytes16(OutPublic->publicArea.type); 
    OutPublic->publicArea.nameAlg = SwapBytes16(OutPublic->publicArea.nameAlg);
    Uint32ToObjectAttributes(SwapBytes32(*(UINT32*)&OutPublic->publicArea.objectAttributes),
        &OutPublic->publicArea.objectAttributes);
    Buffer = (UINT8*) &ResponseBuffer.OutPublic.publicArea.authPolicy;
    OutPublic->publicArea.authPolicy.size = SwapBytes16(ReadUnaligned16((UINT16*) Buffer));
    Buffer += sizeof(UINT16);
    memcpy(&OutPublic->publicArea.authPolicy.buffer[0],
        &ResponseBuffer.OutPublic.publicArea.authPolicy.buffer[0],
        OutPublic->publicArea.authPolicy.size);
    Buffer += OutPublic->publicArea.authPolicy.size;

    Status = DecodePublicParamsAndId_Callback(&Buffer, OutPublic);
    if (EFI_ERROR(Status)) {
        return Status;
    }

    CreationData->size = SwapBytes16(ResponseBuffer.CreationData.size);
    memcpy(&CreationData->creationData, &ResponseBuffer.CreationData.creationData, CreationData->size); // TODO: decode
    CreationHash->size = SwapBytes16(ResponseBuffer.CreationHash.size);
    memcpy(&CreationHash->buffer[0], &ResponseBuffer.CreationHash.buffer[0], CreationHash->size);
    CreationTicket->tag = SwapBytes16(ResponseBuffer.CreationTicket.tag);
    CreationTicket->hierarchy = SwapBytes32(ResponseBuffer.CreationTicket.hierarchy);
    CreationTicket->digest.size = SwapBytes16(ResponseBuffer.CreationTicket.digest.size);
    memcpy(&CreationTicket->digest.buffer[0], &ResponseBuffer.CreationTicket.digest.buffer[0],
        CreationTicket->digest.size);

    return EFI_SUCCESS;
}

UINT32 ObjectAttributesToUint32(TPMA_OBJECT *ObjectAttributes) {
    UINT32 res = 0;
    res |= ObjectAttributes->reserved19_31; 
    res <<= 1; res |= ObjectAttributes->sign; 
    res <<= 1; res |= ObjectAttributes->decrypt; 
    res <<= 1; res |= ObjectAttributes->restricted; 
    res <<= 4; res |= ObjectAttributes->reserved12_15;
    res <<= 1; res |= ObjectAttributes->encryptedDuplication;
    res <<= 1; res |= ObjectAttributes->noDA;
    res <<= 2; res |= ObjectAttributes->reserved8_9;
    res <<= 1; res |= ObjectAttributes->adminWithPolicy;
    res <<= 1; res |= ObjectAttributes->userWithAuth;
    res <<= 1; res |= ObjectAttributes->sensitiveDataOrigin;
    res <<= 1; res |= ObjectAttributes->fixedParent;
    res <<= 1; res |= ObjectAttributes->reserved4;
    res <<= 1; res |= ObjectAttributes->stClear;
    res <<= 1; res |= ObjectAttributes->fixedTPM;
    res <<= 1; res |= ObjectAttributes->reserved1;
    return res;
}

EFI_STATUS Tpm2CreatePrimaryAes(TPMI_RH_HIERARCHY PrimaryHandle, TPMS_AUTH_COMMAND *AuthSession, // in
    TPM2B_SENSITIVE_CREATE *InSensitive, // in
    TPMI_ALG_HASH NameAlg, TPMA_OBJECT *ObjectAttributes, TPM2B_DIGEST *AuthPolicy, // in
    TPMI_AES_KEY_BITS KeyBits, TPMI_ALG_SYM_MODE SymMode, // in 
    TPM2B_DATA *OutsideInfo, TPML_PCR_SELECTION *PcrSelection, // in
    TPM_HANDLE *ObjectHandle, TPM2B_PUBLIC *OutPublic, TPM2B_CREATION_DATA *CreationData, // out
    TPM2B_DIGEST *CreationHash, TPMT_TK_CREATION *CreationTicket, TPM2B_NAME *Name) { // out

    TPM2_CREATE_PRIMARY_COMMAND SendBuffer;
    UINT32 SendBufferSize;
    EFI_STATUS Status;
    UINT8 *Buffer;

    Buffer = (UINT8*) &SendBuffer;
    Status = Tpm2CreatePrimary_Preamble(PrimaryHandle, AuthSession,
        InSensitive, (UINT8**) &Buffer);
    if (EFI_ERROR(Status)) {
        return Status;
    }

    UINT8 *PublicSize = Buffer; // write it later
    Buffer += sizeof(UINT16);
    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(TPM_ALG_SYMCIPHER));
    Buffer += sizeof(UINT16);
    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(NameAlg));
    Buffer += sizeof(UINT16);
    WriteUnaligned32((UINT32*) Buffer, SwapBytes32(ObjectAttributesToUint32(ObjectAttributes)));
    Buffer += sizeof(UINT32);
    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(AuthPolicy->size));
    Buffer += sizeof(UINT16);
    memcpy(Buffer, &AuthPolicy->buffer[0], AuthPolicy->size);
    Buffer += AuthPolicy->size;
    TPMT_SYM_DEF_OBJECT SymDetail;
    SymDetail.algorithm = SwapBytes16(TPM_ALG_AES);
    SymDetail.keyBits.aes = SwapBytes16(KeyBits);
    SymDetail.mode.aes = SwapBytes16(SymMode);
    memcpy(Buffer, &SymDetail, sizeof(SymDetail));
    Buffer += sizeof(SymDetail);
    WriteUnaligned16((UINT16*) Buffer, 0); // unique.sym
    Buffer += sizeof(UINT16);
    WriteUnaligned16((UINT16*) PublicSize, SwapBytes16( (UINT16)( Buffer - PublicSize - 2 ) )); // write it here
    printf("PublicSize: %d\n", (UINT16)( Buffer - PublicSize - 2 ));
    printf("sizeof(TPMU_PUBLIC_PARMS): %lu\n", (unsigned long)sizeof(TPMU_PUBLIC_PARMS));
    printf("sizeof(TPMS_SYMCIPHER_PARMS): %lu\n", (unsigned long)sizeof(TPMS_SYMCIPHER_PARMS));

    Status = Tpm2CreatePrimary_Epilogue(OutsideInfo, PcrSelection, // in
        ObjectHandle, OutPublic, CreationData, // out
        CreationHash, CreationTicket, Name, (UINT8*) &SendBuffer, Buffer,
        DecodePublicParamsAndId_Aes);
    return Status;
}

EFI_STATUS Tpm2CreatePrimary_PremarshalledPublic(TPMI_RH_HIERARCHY PrimaryHandle, TPMS_AUTH_COMMAND *AuthSession, // in
    TPM2B_SENSITIVE_CREATE *InSensitive, // in
    UINT8 *InPublicPremarshalled, UINT16 InPublicPremarshalledSize, // in 
    TPM2B_DATA *OutsideInfo, TPML_PCR_SELECTION *PcrSelection, // in
    TPM_HANDLE *ObjectHandle, TPM2B_CREATION_DATA *CreationData, // out
    TPM2B_DIGEST *CreationHash, TPMT_TK_CREATION *CreationTicket, TPM2B_NAME *Name) { // out

    TPM2_CREATE_PRIMARY_COMMAND SendBuffer;
    UINT32 SendBufferSize;
    EFI_STATUS Status;
    UINT8 *Buffer;

    Buffer = (UINT8*) &SendBuffer;
    Status = Tpm2CreatePrimary_Preamble(PrimaryHandle, AuthSession,
        InSensitive, (UINT8**) &Buffer);
    if (EFI_ERROR(Status)) {
        return Status;
    }

    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(InPublicPremarshalledSize));
    Buffer += sizeof(UINT16);
    memcpy(Buffer, InPublicPremarshalled, InPublicPremarshalledSize);
    Buffer += InPublicPremarshalledSize;

    TPM2B_PUBLIC IgnoreOutPublic;

    Status = Tpm2CreatePrimary_Epilogue(OutsideInfo, PcrSelection, // in
        ObjectHandle, &IgnoreOutPublic, CreationData, // out
        CreationHash, CreationTicket, Name, (UINT8*) &SendBuffer, Buffer,
        DecodePublicParamsAndId_Nop);
    return Status;
}

EFI_STATUS Tpm2Load(TPMI_DH_OBJECT ParentHandle, TPMS_AUTH_COMMAND *AuthSession, // in
    UINT8 *InPrivateMarshalled, UINT16 InPrivateMarshalledSize, // in
    UINT8 *InPublicMarshalled, UINT16 InPublicMarshalledSize, // in
    TPM_HANDLE *ObjectHandle, TPM2B_NAME *Name) { // out

    TPM2_LOAD_COMMAND SendBuffer;
    TPM2_LOAD_RESPONSE RecvBuffer;
    UINT8 *Buffer;
    EFI_STATUS Status;
    TPM_RC ResponseCode;

    SendBuffer.Header.tag = SwapBytes16(TPM_ST_SESSIONS);
    SendBuffer.Header.commandCode = SwapBytes32(TPM_CC_Load);

    SendBuffer.ParentHandle = SwapBytes32(ParentHandle);
    
    Buffer = (UINT8*) &SendBuffer.AuthSessionSize;
    UINT8 *AuthSessionSize = Buffer;
    Buffer += sizeof(UINT32);
    UINT32 SessionInfoSize = CopyAuthSessionCommand(AuthSession, Buffer);
    Buffer += SessionInfoSize;
    WriteUnaligned32((UINT32*) AuthSessionSize, SwapBytes32(SessionInfoSize));

    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(InPrivateMarshalledSize));
    Buffer += sizeof(UINT16);
    memcpy(Buffer, InPrivateMarshalled, InPrivateMarshalledSize);
    Buffer += InPrivateMarshalledSize;

    WriteUnaligned16((UINT16*) Buffer, SwapBytes16(InPublicMarshalledSize));
    Buffer += sizeof(UINT16);
    memcpy(Buffer, InPublicMarshalled, InPublicMarshalledSize);
    Buffer += InPublicMarshalledSize;

    UINT32 SendBufferSize = (UINT32)(Buffer - (UINT8*) &SendBuffer);
    SendBuffer.Header.paramSize = SwapBytes32(SendBufferSize);

    UINT32 RecvBufferSize = sizeof(RecvBuffer);
	Status = Tpm2SubmitCommand (SendBufferSize, (UINT8*)&SendBuffer, &RecvBufferSize, (UINT8*)&RecvBuffer);
	if (EFI_ERROR (Status)) {
        printf("Tpm2Load - Tpm2SubmitCommand - %lu\n", (unsigned long)Status);
		return Status;
	}

	if (RecvBufferSize < sizeof (TPM2_RESPONSE_HEADER)) {
		printf("Tpm2Load - RecvBufferSize Error - %x\n", RecvBufferSize);
		return EFI_DEVICE_ERROR;
	}
	ResponseCode = SwapBytes32(RecvBuffer.Header.responseCode);
	if (ResponseCode != TPM_RC_SUCCESS) {
		printf("Tpm2Load - responseCode - %x\n", ResponseCode);
        return EFI_DEVICE_ERROR;
	}

    *ObjectHandle = SwapBytes32(RecvBuffer.ObjectHandle);

    Name->size = SwapBytes16(RecvBuffer.Name.size);
    if (Name->size > sizeof(Name->name)) {
        printf("Tpm2Load - Name->size error %x\n", Name->size);
        return EFI_DEVICE_ERROR;
    }
    memcpy(&Name->name[0], &RecvBuffer.Name.name[0], Name->size);

    return EFI_SUCCESS;
}
