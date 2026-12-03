/*
 * Cicada Aegis — OQS C Bridge Implementation
 *
 * Wraps liboqs calls for ML-DSA-65 and ML-KEM-768 into a simple C API
 * that can be called from Swift via the bridging header.
 *
 * This file links against liboqs.a. Build liboqs with:
 *   cmake -DCMAKE_OSX_ARCHITECTURES=arm64 \
 *         -DCMAKE_SYSTEM_NAME=iOS \
 *         -DCMAKE_OSX_DEPLOYMENT_TARGET=14.0 \
 *         -DOQS_ENABLE_SIG_ML_DSA=ON \
 *         -DOQS_ENABLE_KEM_ML_KEM=ON ..
 */

#include "OqsBridge.h"
#include <oqs/oqs.h>
#include <stdlib.h>
#include <string.h>

/* ── ML-DSA-65 (Digital Signatures) ─────────────────────────────────────── */

OqsKeyPair* oqs_ml_dsa65_keygen(void) {
    OQS_SIG *sig = NULL;
    OqsKeyPair *kp = NULL;
    OqsKeyPair *result = NULL;

    sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) {
        goto cleanup;
    }

    kp = (OqsKeyPair *)calloc(1, sizeof(OqsKeyPair));
    if (!kp) {
        goto cleanup;
    }

    kp->public_key_length = sig->length_public_key;
    kp->secret_key_length = sig->length_secret_key;
    kp->public_key = (uint8_t *)malloc(kp->public_key_length);
    kp->secret_key = (uint8_t *)malloc(kp->secret_key_length);
    if (!kp->public_key || !kp->secret_key) {
        goto cleanup;
    }

    if (OQS_SIG_keypair(sig, kp->public_key, kp->secret_key) != OQS_SUCCESS) {
        goto cleanup;
    }

    result = kp;
    kp = NULL;

cleanup:
    if (kp != NULL) {
        oqs_free_keypair(kp);
    }
    if (sig != NULL) {
        OQS_SIG_free(sig);
    }
    return result;
}

OqsBuffer* oqs_ml_dsa65_sign(
    const uint8_t *message, size_t message_len,
    const uint8_t *secret_key, size_t secret_key_len
) {
    OQS_SIG *sig = NULL;
    OqsBuffer *buf = NULL;
    OqsBuffer *result = NULL;
    size_t sig_len = 0;

    if (!message || !secret_key) {
        goto cleanup;
    }

    sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) {
        goto cleanup;
    }

    /* Verify exact secret key length before allocating or calling liboqs. */
    if (secret_key_len != sig->length_secret_key) {
        goto cleanup;
    }

    buf = (OqsBuffer *)calloc(1, sizeof(OqsBuffer));
    if (!buf) {
        goto cleanup;
    }

    buf->data = (uint8_t *)malloc(sig->length_signature);
    if (!buf->data) {
        goto cleanup;
    }
    /* Track allocated size so cleanup cleanses the full buffer on failure. */
    buf->length = sig->length_signature;

    if (OQS_SIG_sign(sig, buf->data, &sig_len,
                     message, message_len, secret_key) != OQS_SUCCESS ||
        sig_len > sig->length_signature) {
        goto cleanup;
    }

    buf->length = sig_len;
    result = buf;
    buf = NULL;

cleanup:
    if (buf != NULL) {
        oqs_free_buffer(buf);
    }
    if (sig != NULL) {
        OQS_SIG_free(sig);
    }
    return result;
}

int oqs_ml_dsa65_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key, size_t public_key_len
) {
    OQS_SIG *sig = NULL;
    int valid = 0;

    if (!message || !signature || !public_key) {
        goto cleanup;
    }

    sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) {
        goto cleanup;
    }

    /* Enforce exact public key length and signature length bounds before liboqs. */
    if (public_key_len != sig->length_public_key ||
        signature_len == 0 ||
        signature_len > sig->length_signature) {
        goto cleanup;
    }

    if (OQS_SIG_verify(sig, message, message_len,
                       signature, signature_len, public_key) == OQS_SUCCESS) {
        valid = 1;
    }

cleanup:
    if (sig != NULL) {
        OQS_SIG_free(sig);
    }
    return valid;
}

/* ── ML-KEM-768 (Key Encapsulation Mechanism) ───────────────────────────── */

OqsKeyPair* oqs_ml_kem768_keygen(void) {
    OQS_KEM *kem = NULL;
    OqsKeyPair *kp = NULL;
    OqsKeyPair *result = NULL;

    kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) {
        goto cleanup;
    }

    kp = (OqsKeyPair *)calloc(1, sizeof(OqsKeyPair));
    if (!kp) {
        goto cleanup;
    }

    kp->public_key_length = kem->length_public_key;
    kp->secret_key_length = kem->length_secret_key;
    kp->public_key = (uint8_t *)malloc(kp->public_key_length);
    kp->secret_key = (uint8_t *)malloc(kp->secret_key_length);
    if (!kp->public_key || !kp->secret_key) {
        goto cleanup;
    }

    if (OQS_KEM_keypair(kem, kp->public_key, kp->secret_key) != OQS_SUCCESS) {
        goto cleanup;
    }

    result = kp;
    kp = NULL;

cleanup:
    if (kp != NULL) {
        oqs_free_keypair(kp);
    }
    if (kem != NULL) {
        OQS_KEM_free(kem);
    }
    return result;
}

OqsEncapsResult* oqs_ml_kem768_encaps(
    const uint8_t *public_key, size_t public_key_len
) {
    OQS_KEM *kem = NULL;
    OqsEncapsResult *er = NULL;
    OqsEncapsResult *result = NULL;

    if (!public_key) {
        goto cleanup;
    }

    kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) {
        goto cleanup;
    }

    if (public_key_len != kem->length_public_key) {
        goto cleanup;
    }

    er = (OqsEncapsResult *)calloc(1, sizeof(OqsEncapsResult));
    if (!er) {
        goto cleanup;
    }

    er->ciphertext_length = kem->length_ciphertext;
    er->shared_secret_length = kem->length_shared_secret;
    er->ciphertext = (uint8_t *)malloc(er->ciphertext_length);
    er->shared_secret = (uint8_t *)malloc(er->shared_secret_length);
    if (!er->ciphertext || !er->shared_secret) {
        goto cleanup;
    }

    if (OQS_KEM_encaps(kem, er->ciphertext, er->shared_secret,
                       public_key) != OQS_SUCCESS) {
        goto cleanup;
    }

    result = er;
    er = NULL;

cleanup:
    if (er != NULL) {
        oqs_free_encaps(er);
    }
    if (kem != NULL) {
        OQS_KEM_free(kem);
    }
    return result;
}

OqsBuffer* oqs_ml_kem768_decaps(
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *secret_key, size_t secret_key_len
) {
    OQS_KEM *kem = NULL;
    OqsBuffer *buf = NULL;
    OqsBuffer *result = NULL;

    if (!ciphertext || !secret_key) {
        goto cleanup;
    }

    kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) {
        goto cleanup;
    }

    /* Enforce exact ciphertext and secret key lengths before allocation or liboqs. */
    if (ciphertext_len != kem->length_ciphertext ||
        secret_key_len != kem->length_secret_key) {
        goto cleanup;
    }

    buf = (OqsBuffer *)calloc(1, sizeof(OqsBuffer));
    if (!buf) {
        goto cleanup;
    }

    buf->data = (uint8_t *)malloc(kem->length_shared_secret);
    if (!buf->data) {
        goto cleanup;
    }
    buf->length = kem->length_shared_secret;

    if (OQS_KEM_decaps(kem, buf->data, ciphertext, secret_key) != OQS_SUCCESS) {
        goto cleanup;
    }

    result = buf;
    buf = NULL;

cleanup:
    if (buf != NULL) {
        oqs_free_buffer(buf);
    }
    if (kem != NULL) {
        OQS_KEM_free(kem);
    }
    return result;
}

/* ── Memory management ──────────────────────────────────────────────────── */

void oqs_free_buffer(OqsBuffer *buf) {
    if (buf) {
        if (buf->data) {
            /* Zero-wipe secret data before freeing. */
            OQS_MEM_cleanse(buf->data, buf->length);
            free(buf->data);
        }
        free(buf);
    }
}

void oqs_free_keypair(OqsKeyPair *kp) {
    if (kp) {
        if (kp->public_key) free(kp->public_key);
        if (kp->secret_key) {
            OQS_MEM_cleanse(kp->secret_key, kp->secret_key_length);
            free(kp->secret_key);
        }
        free(kp);
    }
}

void oqs_free_encaps(OqsEncapsResult *er) {
    if (er) {
        if (er->ciphertext) free(er->ciphertext);
        if (er->shared_secret) {
            OQS_MEM_cleanse(er->shared_secret, er->shared_secret_length);
            free(er->shared_secret);
        }
        free(er);
    }
}
