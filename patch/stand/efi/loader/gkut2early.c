#include "gkut2fs.h"
#include "gkut2dec.h"
#include "gkut2early.h"
#include "gkut2parse.h"
#include "gkut2auth.h"
#include "gkut2util.h"
#include "gkut2crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

EFI_STATUS gkut2_read_necessary(GKUT2_READ_NECESSARY_RESULT *res) {
    EFI_STATUS Status;
    UINT64 Size;

    if (res == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    Status = gkut2_efi_open_volume();
    if (EFI_ERROR(Status)) {
        printf("gkut2_read_necessary - gkut2_efi_open_volume - %lu\n", (unsigned long)Status);
        return Status;
    }

    Size = sizeof(res->salt.buffer);
    Status = gkut2_efi_read_file("/efi/freebsd/gkut2/salt", &Size, &res->salt.buffer[0], 0);
    res->salt.size = Size;
    if (EFI_ERROR(Status)) {
        printf("gkut2_read_necessary - gkut2_efi_read_file - salt - %lu\n", (unsigned long)Status);
        goto cleanup;
    }

    Size = sizeof(res->iv.buffer);
    Status = gkut2_efi_read_file("/efi/freebsd/gkut2/iv", &Size, &res->iv.buffer[0], 0);
    res->iv.size = Size;
    if (EFI_ERROR(Status)) {
        printf("gkut2_read_necessary - gkut2_efi_read_file - iv - %lu\n", (unsigned long)Status);
        goto cleanup;
    }

    Size = sizeof(res->sym_pub.buffer);
    Status = gkut2_efi_read_file("/efi/freebsd/gkut2/sym.pub", &Size, (UINT8 *)&res->sym_pub.buffer[0], 2);
    res->sym_pub.size = Size;
    if (EFI_ERROR(Status)) {
        printf("gkut2_read_necessary - gkut2_efi_read_file - sym.pub - %lu\n", (unsigned long)Status);
        goto cleanup;
    }

    Size = sizeof(res->sym_priv.buffer);
    Status = gkut2_efi_read_file("/efi/freebsd/gkut2/sym.priv", &Size, &res->sym_priv.buffer[0], 2);
    res->sym_priv.size = Size;
    if (EFI_ERROR(Status)) {
        printf("gkut2_read_necessary - gkut2_efi_read_file - sym.priv - %lu\n", (unsigned long)Status);
        goto cleanup;
    }

    Size = sizeof(res->geli_key_enc.buffer);
    Status = gkut2_efi_read_file("/efi/freebsd/gkut2/geli_key.enc", &Size, &res->geli_key_enc.buffer[0], 0);
    res->geli_key_enc.size = Size;
    if (EFI_ERROR(Status)) {
        printf("gkut2_read_necessary - gkut2_efi_read_file - geli_key.enc - %lu\n", (unsigned long)Status);
        goto cleanup;
    }

    Size = sizeof(res->policy_pcr.buffer) - 1;
    Status = gkut2_efi_read_file("/efi/freebsd/gkut2/policy_pcr", &Size, &res->policy_pcr.buffer[0], 0);
    res->policy_pcr.size = Size;
    res->policy_pcr.buffer[Size] = 0;
    if (EFI_ERROR(Status)) {
        printf("gkut2_read_necessary - gkut2_efi_read_file - policy_pcr - %lu\n", (unsigned long)Status);
        goto cleanup;
    }

    GKUT2B_HANDLE_TEXT primary_handle_text;
    Size = sizeof(primary_handle_text.buffer) - 1;
    Status = gkut2_efi_read_file("/efi/freebsd/gkut2/primary_handle", &Size, &primary_handle_text.buffer[0], 0);
    if (EFI_ERROR(Status)) {
        printf("gkut2_read_necessary - gkut2_efi_read_file - primary_handle - %lu\n", (unsigned long)Status);
        goto cleanup;
    }
    primary_handle_text.size = Size;
    primary_handle_text.buffer[Size] = 0;
    res->primary_handle = (UINT32)strtoul((const char *)&primary_handle_text.buffer[0], NULL, 0);

cleanup:
    (void)gkut2_efi_close_volume();
    return Status;
}

EFI_STATUS gkut2_start_hmac_session(TPMI_SH_AUTH_SESSION *SessionHandle) {
    EFI_STATUS status;

    TPM2B_DIGEST NonceCaller = { .size = 16 };
    TPM2B_ENCRYPTED_SECRET Salt = { .size = 0 };
    TPMT_SYM_DEF Symmetric = { .algorithm = TPM_ALG_NULL };
    TPM2B_NONCE NonceTPM;

    status = gkut2_random_bytes(&NonceCaller.buffer[0], NonceCaller.size);
    if (EFI_ERROR(status)) {
        printf("gkut2_start_hmac_session - gkut2_random_bytes - 0x%lX\n", (unsigned long)status);
        return status;
    }

    status = Tpm2StartAuthSession(
        TPM_RH_NULL,    // TpmKey
        TPM_RH_NULL,    // Bind
        &NonceCaller,
        &Salt,
        TPM_SE_HMAC,    // SessionType
        &Symmetric,
        TPM_ALG_SHA256, // AuthHash
        SessionHandle,
        &NonceTPM
    );
    if (status != EFI_SUCCESS) {
        printf("Tpm2StartAuthSession() failed - 0x%lx.\n", (unsigned long)status);
        return status;
    }

    return EFI_SUCCESS;
}

EFI_STATUS gkut2_start_policy_session(TPMI_SH_AUTH_SESSION *SessionHandle, TPMS_PCR_SELECTION *pcr_selection) {
    EFI_STATUS status;

    TPM2B_DIGEST NonceCaller = { .size = 16 };
    TPM2B_ENCRYPTED_SECRET Salt = { .size = 0 };
    TPMT_SYM_DEF Symmetric = { .algorithm = TPM_ALG_NULL };
    TPM2B_NONCE NonceTPM;

    status = gkut2_random_bytes(&NonceCaller.buffer[0], NonceCaller.size);
    if (EFI_ERROR(status)) {
        printf("gkut2_start_policy_session - gkut2_random_bytes - 0x%lX\n", (unsigned long)status);
        return status;
    }

    status = Tpm2StartAuthSession(
        TPM_RH_NULL,    // TpmKey
        TPM_RH_NULL,    // Bind
        &NonceCaller,
        &Salt,
        TPM_SE_POLICY,  // SessionType
        &Symmetric,
        TPM_ALG_SHA256, // AuthHash
        SessionHandle,
        &NonceTPM
    );
    if (status != EFI_SUCCESS) {
        printf("Tpm2StartAuthSession() failed - 0x%lx.\n", (unsigned long)status);
        return status;
    }

    TPM2B_DIGEST PcrDigest = { .size = 0 };
    TPML_PCR_SELECTION Pcrs = {
        .count = 1,
        .pcrSelections = {
            *pcr_selection
        }
    };
    status = Tpm2PolicyPCR(
        *SessionHandle,     // PolicySession
        &PcrDigest,
        &Pcrs
    );
    if (status != EFI_SUCCESS) {
        printf("Tpm2PolicyPCR() failed - 0x%lx.\n", (unsigned long)status);
        return status;
    }

    return EFI_SUCCESS;
}

static EFI_STATUS start_salted_encrypt_session(
    TPM_HANDLE primary_handle,
    const UINT8 pub_x[32],
    const UINT8 pub_y[32],
    TPMI_SH_AUTH_SESSION *SessionHandle,
    TPM2B_NONCE *NonceTPM,
    UINT8 SessionKey[32]) {

    UINT8 d_e[32], qe_x[32], qe_y[32], z_x[32], salt[32];
    TPM2B_DIGEST NonceCaller = { .size = 16 };
    TPM2B_ENCRYPTED_SECRET Salt;
    TPMT_SYM_DEF Symmetric;
    EFI_STATUS status;

    status = gkut2_random_bytes(NonceCaller.buffer, NonceCaller.size);
    if (EFI_ERROR(status)) {
        goto out;
    }

    status = gkut2_p256_keygen(d_e, qe_x, qe_y);
    if (EFI_ERROR(status)) {
        goto out;
    }

    status = gkut2_p256_ecdh(d_e, pub_x, pub_y, z_x);
    if (EFI_ERROR(status)) {
        goto out;
    }

    gkut2_kdfe_sha256(z_x, sizeof(z_x), "SECRET",
                      qe_x, sizeof(qe_x), pub_x, 32,
                      salt, sizeof(salt));

    /* TPM2B_ENCRYPTED_SECRET for ECC = marshalled TPMS_ECC_POINT (x, y). */
    Salt.size = 2 + 32 + 2 + 32;
    Salt.secret[0] = 0x00;
    Salt.secret[1] = 0x20;
    memcpy(Salt.secret + 2, qe_x, 32);
    Salt.secret[34] = 0x00;
    Salt.secret[35] = 0x20;
    memcpy(Salt.secret + 36, qe_y, 32);

    memset(&Symmetric, 0, sizeof(Symmetric));
    Symmetric.algorithm = TPM_ALG_AES;
    Symmetric.keyBits.aes = 128;
    Symmetric.mode.aes = TPM_ALG_CFB;

    /* Separate unbound TPM_SE_HMAC session for response parameter encryption
     * so object.authValue (.symauthvalue) is not mixed into the CFB KDF. */
    status = Tpm2StartAuthSession(
        primary_handle,
        TPM_RH_NULL,
        &NonceCaller,
        &Salt,
        TPM_SE_HMAC,
        &Symmetric,
        TPM_ALG_SHA256,
        SessionHandle,
        NonceTPM
    );
    if (EFI_ERROR(status)) {
        printf("Tpm2StartAuthSession(salted) failed - 0x%lx.\n", (unsigned long)status);
        goto out;
    }

    gkut2_kdfa_sha256(salt, sizeof(salt), "ATH",
                      NonceTPM->buffer, NonceTPM->size,
                      NonceCaller.buffer, NonceCaller.size,
                      256, SessionKey);

out:
    explicit_bzero(d_e, sizeof(d_e));
    explicit_bzero(z_x, sizeof(z_x));
    explicit_bzero(salt, sizeof(salt));
    return status;
}

EFI_STATUS gkut2_decrypt_key(GKUT2_READ_NECESSARY_RESULT *input, UINT8 *key, UINT64 *key_size) {
    EFI_STATUS Status;
    TPMS_PCR_SELECTION pcr_selection;
    TPMI_SH_AUTH_SESSION HmacSessionHandle = 0;
    TPMI_SH_AUTH_SESSION PcrSessionHandle = 0;
    TPMI_SH_AUTH_SESSION EncSessionHandle = 0;
    TPM_HANDLE SymKeyHandle = 0;
    TPM2B_NAME SymKeyName;
    TPM2B_MAX_BUFFER OutData;
    TPM2B_IV OutIv;
    UINT8 pub_x[32], pub_y[32];
    UINT8 session_key[32];
    TPM2B_NONCE NonceTPM;
    int is_ecc = 0;

    memset(&OutData, 0, sizeof(OutData));
    memset(session_key, 0, sizeof(session_key));

    Status = gkut2_start_hmac_session(&HmacSessionHandle);
    if (EFI_ERROR(Status)) {
        printf("gkut2_decrypt_key - gkut2_start_hmac_session - %lu\n", (unsigned long)Status);
        goto cleanup;
    }

    TPMS_AUTH_COMMAND HmacAuthSession = {
        .sessionHandle = HmacSessionHandle,
        .nonce = { .size = 0 },
        .sessionAttributes = { 0 },
        .hmac = { .size = 0 }
    };

    Status = Tpm2Load(input->primary_handle, &HmacAuthSession,
        &input->sym_priv.buffer[0], input->sym_priv.size,
        &input->sym_pub.buffer[0], input->sym_pub.size,
        &SymKeyHandle, &SymKeyName);
    if (EFI_ERROR(Status)) {
        printf("gkut2_decrypt_key - Tpm2Load - %lu\n", (unsigned long)Status);
        goto cleanup;
    }

    Status = gkut2_parse_efivar_policy_spec((char *)&input->policy_pcr.buffer[0],
        &pcr_selection.hash, &pcr_selection.pcrSelect[0], &pcr_selection.sizeofSelect);
    if (EFI_ERROR(Status)) {
        printf("gkut2_decrypt_key - gkut2_parse_efivar_policyspec - %lu\n", (unsigned long)Status);
        goto cleanup;
    }

    Status = gkut2_start_policy_session(&PcrSessionHandle, &pcr_selection);
    if (EFI_ERROR(Status)) {
        printf("gkut2_decrypt_key - gkut2_start_policy_session - %lu\n", (unsigned long)Status);
        goto cleanup;
    }

    Status = Tpm2ReadPublicEccP256(input->primary_handle, pub_x, pub_y, &is_ecc);
    if (EFI_ERROR(Status)) {
        is_ecc = 0;
    }

    TPMS_AUTH_COMMAND PcrAuthSession;
    memset(&PcrAuthSession, 0, sizeof(PcrAuthSession));
    PcrAuthSession.sessionHandle = PcrSessionHandle;

    TPM2B_MAX_BUFFER InData;
    InData.size = input->geli_key_enc.size;
    memcpy(&InData.buffer[0], &input->geli_key_enc.buffer[0], input->geli_key_enc.size);

    if (is_ecc) {
        Status = start_salted_encrypt_session(input->primary_handle, pub_x, pub_y,
            &EncSessionHandle, &NonceTPM, session_key);
        if (EFI_ERROR(Status)) {
            printf("gkut2_decrypt_key - start_salted_encrypt_session - %lu\n", (unsigned long)Status);
            goto cleanup;
        }

        TPMS_AUTH_COMMAND EncAuthSession;
        memset(&EncAuthSession, 0, sizeof(EncAuthSession));
        EncAuthSession.sessionHandle = EncSessionHandle;
        EncAuthSession.nonce.size = 16;
        Status = gkut2_random_bytes(EncAuthSession.nonce.buffer, EncAuthSession.nonce.size);
        if (EFI_ERROR(Status)) {
            goto cleanup;
        }
        EncAuthSession.sessionAttributes.encrypt = 1;

        Status = Tpm2EncryptDecryptEx(SymKeyHandle, &PcrAuthSession, &EncAuthSession,
            1 /* decrypt */, TPM_ALG_CFB,
            &input->iv, &InData, &OutData, &OutIv,
            session_key, sizeof(session_key), &SymKeyName, &NonceTPM);
    } else {
        printf("GKUT2: warning: non-ECC primary; TPM bus encryption unavailable\n");
        Status = Tpm2EncryptDecrypt(SymKeyHandle, &PcrAuthSession,
            1 /* decrypt */, TPM_ALG_CFB,
            &input->iv, &InData, &OutData, &OutIv);
    }

    if (EFI_ERROR(Status)) {
        printf("gkut2_decrypt_key - Tpm2EncryptDecrypt - %lu\n", (unsigned long)Status);
        goto cleanup;
    }

    if (OutData.size > *key_size) {
        printf("gkut2_decrypt_key - decrypted key size too large - %d\n", OutData.size);
        Status = EFI_BUFFER_TOO_SMALL;
        goto cleanup;
    }

    memcpy(key, &OutData.buffer[0], OutData.size);
    *key_size = OutData.size;
    Status = EFI_SUCCESS;

cleanup:
    if (EncSessionHandle != 0) {
        (void)Tpm2FlushContext(EncSessionHandle);
    }
    if (PcrSessionHandle != 0) {
        (void)Tpm2FlushContext(PcrSessionHandle);
    }
    if (HmacSessionHandle != 0) {
        (void)Tpm2FlushContext(HmacSessionHandle);
    }
    if (SymKeyHandle != 0) {
        (void)Tpm2FlushContext(SymKeyHandle);
    }
    explicit_bzero(&OutData.buffer[0], sizeof(OutData.buffer));
    explicit_bzero(session_key, sizeof(session_key));
    explicit_bzero(pub_x, sizeof(pub_x));
    explicit_bzero(pub_y, sizeof(pub_y));
    return Status;
}
