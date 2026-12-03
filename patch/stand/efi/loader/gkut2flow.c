#ifdef _STANDALONE
#include <sys/param.h>
#endif

#include <efi.h>
#include <efilib.h>
#include <efichar.h>

#include "gkut2early.h"
#include "gkut2late.h"
#include "gkut2flow.h"
#include "gkut2util.h"
#include "gkut2morc.h"
#include "gkut2fido2.h"
#include "gkut2fs.h"

#include "geliboot.h"

#include <time.h>

#include <stdlib.h>

#define TPM2_PAUSE_BEFORE_EXIT 10
#define NONCE_SIZE 64


static void pause_and_exit(EFI_STATUS status);


static EFI_STATUS gkut2_set_env_vars(GKUT2B_SALT *salt, GKUT2B_GELI_KEY *geli_key) {
    UINT8 nonce[NONCE_SIZE];
    UINT8 nonce_hex[NONCE_SIZE * 2 + 1];
    UINT8 buffer[sizeof(salt->buffer) + sizeof(geli_key->buffer)];
    UINT8 digest[SHA256_DIGEST_SIZE];
    UINT8 buffer2[SHA256_DIGEST_SIZE + NONCE_SIZE];
    UINT8 digest_hex[SHA256_DIGEST_SIZE * 2 + 1];
    EFI_STATUS status;

    status = gkut2_random_bytes(&nonce[0], NONCE_SIZE);
    if (EFI_ERROR(status)) {
        printf("gkut2_set_env_vars - gkut2_random_bytes - 0x%lX\n", (unsigned long)status);
        return status;
    }
    gkut2_bin2hex(&nonce[0], NONCE_SIZE, &nonce_hex[0]);

    memcpy(&buffer[0], &salt->buffer[0], salt->size);
    memcpy(&buffer[salt->size], &geli_key->buffer[0], geli_key->size);
    gkut2_sha256((const char *)&buffer[0], salt->size + geli_key->size, (char *)&digest[0]);
    explicit_bzero(&buffer[0], sizeof(buffer));

    memcpy(&buffer2[0], &digest[0], SHA256_DIGEST_SIZE);
    memcpy(&buffer2[SHA256_DIGEST_SIZE], &nonce[0], NONCE_SIZE);
    gkut2_sha256((const char *)&buffer2[0], SHA256_DIGEST_SIZE + NONCE_SIZE, (char *)&digest[0]);
    explicit_bzero(&buffer2[0], sizeof(buffer2));

    gkut2_bin2hex(&digest[0], SHA256_DIGEST_SIZE, &digest_hex[0]);

    setenv("kern.geom.eli.kut2.nonce", (const char *)nonce_hex, 1);
    setenv("kern.geom.eli.kut2.digest", (const char *)digest_hex, 1);
    setenv("autoboot_delay", "-1", 1);
    setenv("beastie_disable", "YES", 1);

    explicit_bzero(nonce, sizeof(nonce));
    explicit_bzero(nonce_hex, sizeof(nonce_hex));
    explicit_bzero(digest, sizeof(digest));
    explicit_bzero(digest_hex, sizeof(digest_hex));

    return EFI_SUCCESS;
}


/* mode file on the ESP: "and" = composite (TPM2 AND FIDO2), anything else
 * (including a missing file, i.e. older provisioning) = fallback chain. */
static int gkut2_require_both(void) {
    UINT8 buf[16];
    UINT64 sz = sizeof(buf);
    int and_mode = 0;
    if (EFI_ERROR(gkut2_efi_open_volume()))
        return 0;
    if (!EFI_ERROR(gkut2_efi_read_file("/efi/freebsd/gkut2/mode", &sz, buf, 0))) {
        while (sz > 0 && (buf[sz - 1] == '\n' || buf[sz - 1] == '\r' ||
                          buf[sz - 1] == ' ' || buf[sz - 1] == '\t'))
            sz--;
        if (sz == 3 && memcmp(buf, "and", 3) == 0)
            and_mode = 1;
    }
    (void)gkut2_efi_close_volume();
    return and_mode;
}


EFI_STATUS gkut2_early(GKUT2_STATE *state) {
    struct hmac_ctx hmac;
    UINT8 key[G_ELI_USERKEYLEN];
    EFI_STATUS status;
    int have_key = 0;
    int require_both = gkut2_require_both();

    status = gkut2_request_memory_overwrite();
    if (EFI_ERROR(status)) {
        printf("gkut2_early - gkut2_request_memory_overwrite - 0x%lX\n", (unsigned long)status);
#ifdef LOADER_GKUT2_IGNORE_MORC_ERROR
        printf("Warning! Memory Overwrite Request Control variable is BROKEN!!!\n");
#else
        gkut2_recovery_banner(require_both);
        return status;
#endif
    }

    /* Composite policy: with mode="and" the GELI key is XOR-split into a
     * TPM2-wrapped share and a FIDO2-wrapped share; BOTH must release. */
    UINT8 tpm_key[G_ELI_USERKEYLEN];
    UINT8 fido_key[G_ELI_USERKEYLEN];
    UINT64 tpm_size = 0;
    int tpm_ok = 0;

    memset(tpm_key, 0, sizeof(tpm_key));
    memset(fido_key, 0, sizeof(fido_key));

    /* Factor 1: TPM2 (PCR-policy wrapped key or share). */
    GKUT2_READ_NECESSARY_RESULT res;
    if (gkut2_read_necessary(&res) == EFI_SUCCESS) {
        tpm_size = sizeof(tpm_key);
        if (gkut2_decrypt_key(&res, &tpm_key[0], &tpm_size) == EFI_SUCCESS &&
            tpm_size <= sizeof(tpm_key)) {
            memcpy(&state->salt.buffer[0], &res.salt.buffer[0], res.salt.size);
            state->salt.size = res.salt.size;
            tpm_ok = 1;
        }
    }

    if (require_both) {
        /* K = TPM share XOR FIDO share. One share alone reveals nothing, so
         * a missing factor falls straight through to the recovery prompt. */
        if (tpm_ok && tpm_size == G_ELI_USERKEYLEN &&
            gkut2_fido2_unlock(state, &fido_key[0]) == EFI_SUCCESS) {
            for (UINTN i = 0; i < G_ELI_USERKEYLEN; i++)
                state->geli_key.buffer[i] = tpm_key[i] ^ fido_key[i];
            state->geli_key.size = G_ELI_USERKEYLEN;
            have_key = 1;
        }
    } else {
        /* Factor 2: FIDO2 security key, only if TPM2 did not release. */
        if (tpm_ok) {
            memcpy(&state->geli_key.buffer[0], tpm_key, (UINTN)tpm_size);
            state->geli_key.size = (UINT8)tpm_size;
            have_key = 1;
        } else if (gkut2_fido2_unlock(state, &state->geli_key.buffer[0]) == EFI_SUCCESS) {
            state->geli_key.size = G_ELI_USERKEYLEN;
            have_key = 1;
        }
    }
    explicit_bzero(tpm_key, sizeof(tpm_key));
    explicit_bzero(fido_key, sizeof(fido_key));

    if (have_key) {
        state->KeyWasDecrypted = 1;
        g_eli_crypto_hmac_init(&hmac, NULL, 0);
        g_eli_crypto_hmac_update(&hmac, &state->geli_key.buffer[0], state->geli_key.size);
        g_eli_crypto_hmac_final(&hmac, &key[0], 0);
        geli_add_key(&key[0]);
        explicit_bzero(&key[0], sizeof(key));
        explicit_bzero(&hmac, sizeof(hmac));
        return EFI_SUCCESS;
    }

    /* No automatic factor succeeded: fall back to the recovery passphrase
     * with a friendly explanation (the GELI prompt follows). */
    state->KeyWasDecrypted = 0;
    explicit_bzero(&state->geli_key.buffer[0], sizeof(state->geli_key.buffer));
    gkut2_recovery_banner(require_both);
    return EFI_SUCCESS;
}


void gkut2_late(GKUT2_STATE *state) {
    EFI_STATUS status;

    if (state->KeyWasDecrypted) {
        status = gkut2_check_rootfs_marker(&state->salt, &state->geli_key);
        if (EFI_ERROR(status)) {
            printf("gkut2_late - gkut2_check_passphrase_marker - %lu\n", (unsigned long)status);
            goto Error;
        }

        status = gkut2_set_env_vars(&state->salt, &state->geli_key);
        if (EFI_ERROR(status)) {
            printf("gkut2_late - gkut2_set_env_vars - %lu\n", (unsigned long)status);
            goto Error;
        }

        explicit_bzero(&state->geli_key.buffer[0], sizeof(state->geli_key.buffer));
    }

    status = gkut2_pcr_extend();
    if (EFI_ERROR(status)) {
        printf("gkut2_late - gkut2_pcr_extend - %lu\n", (unsigned long)status);
        if (state->KeyWasDecrypted) {
            pause_and_exit(status);
        }
    }

    return;

Error:
    explicit_bzero(&state->geli_key.buffer[0], sizeof(state->geli_key.buffer));
    pause_and_exit(status);
}


static void gkut2_pause(time_t secs) {
	time_t now;
	time_t then = getsecs();
	do {
		now = getsecs();
	} while (now - then < secs);
}


void gkut2_destroy_crypto_info(void) {
	struct keybuf *freeme = (struct keybuf *)malloc(sizeof(struct keybuf) + sizeof(struct keybuf_ent) * GELI_MAX_KEYS);
	if (freeme == NULL)
		return;
	freeme->kb_nents = GELI_MAX_KEYS;
	for (unsigned int i = 0; i < GELI_MAX_KEYS; i++) {
		freeme->kb_ents[i].ke_type = KEYBUF_TYPE_GELI;
		explicit_bzero(&freeme->kb_ents[i].ke_data[0], MAX_KEY_BYTES);
	}
	geli_import_key_buffer(freeme);
	(void)free(freeme);
}


static void pause_and_exit(EFI_STATUS status) {
	gkut2_destroy_crypto_info();
	gkut2_pause(TPM2_PAUSE_BEFORE_EXIT);
	efi_exit(status);
}
