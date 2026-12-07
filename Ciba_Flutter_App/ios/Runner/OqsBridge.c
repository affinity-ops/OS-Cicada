/*
 * Cicada Aegis — OQS C Bridge Implementation
 *
 * Wraps liboqs calls for ML-DSA-65, ML-DSA-87, SLH-DSA-SHA2-128f,
 * ML-KEM-768, and ML-KEM-1024 into a hardened C API callable from Swift
 * via the bridging header.
 *
 * Security invariants:
 *   - Every function validates non-NULL pointers and exact byte lengths
 *     (len == expected_len) BEFORE any allocation or liboqs invocation.
 *   - Every calloc()/malloc() and OQS_*_new() result is checked.
 *   - Unified goto cleanup releases all resources and wipes sensitive
 *     buffers with OQS_MEM_cleanse().
 *
 * Build liboqs for iOS with:
 *   cmake -DCMAKE_OSX_ARCHITECTURES=arm64 \
 *         -DCMAKE_SYSTEM_NAME=iOS \
 *         -DCMAKE_OSX_DEPLOYMENT_TARGET=14.0 \
 *         -DOQS_ENABLE_SIG_ML_DSA=ON \
 *         -DOQS_ENABLE_SIG_SLH_DSA=ON \
 *         -DOQS_ENABLE_KEM_ML_KEM=ON \
 *         -DOQS_MINIMAL_BUILD="SIG_ml_dsa_65;SIG_ml_dsa_87;SIG_slh_dsa_pure_sha2_128f;KEM_ml_kem_768;KEM_ml_kem_1024" \
 *         -DOQS_BUILD_ONLY_LIB=ON \
 *         -DOQS_USE_OPENSSL=OFF ..
 */

#include "OqsBridge.h"
#include <oqs/oqs.h>
#include <stdlib.h>
#include <string.h>

/* ── Generic Hardened Signature Helpers ─────────────────────────────────── */

static OqsKeyPair* oqs_sig_keygen_alg(const char *alg_name) {
    OQS_SIG *sig = NULL;
    OqsKeyPair *kp = NULL;
    OqsKeyPair *result = NULL;

    sig = OQS_SIG_new(alg_name);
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

static OqsBuffer* oqs_sig_sign_alg(
    const char *alg_name,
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

    sig = OQS_SIG_new(alg_name);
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
        sig_len == 0 ||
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

static int oqs_sig_verify_alg(
    const char *alg_name,
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key, size_t public_key_len
) {
    OQS_SIG *sig = NULL;
    int valid = 0;

    if (!message || !signature || !public_key) {
        goto cleanup;
    }

    sig = OQS_SIG_new(alg_name);
    if (!sig) {
        goto cleanup;
    }

    /* Enforce exact public key and signature lengths before calling liboqs. */
    if (public_key_len != sig->length_public_key ||
        signature_len != sig->length_signature) {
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

/* ── Generic Hardened KEM Helpers ───────────────────────────────────────── */

static OqsKeyPair* oqs_kem_keygen_alg(const char *alg_name) {
    OQS_KEM *kem = NULL;
    OqsKeyPair *kp = NULL;
    OqsKeyPair *result = NULL;

    kem = OQS_KEM_new(alg_name);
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

static OqsEncapsResult* oqs_kem_encaps_alg(
    const char *alg_name,
    const uint8_t *public_key, size_t public_key_len
) {
    OQS_KEM *kem = NULL;
    OqsEncapsResult *er = NULL;
    OqsEncapsResult *result = NULL;

    if (!public_key) {
        goto cleanup;
    }

    kem = OQS_KEM_new(alg_name);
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

static OqsBuffer* oqs_kem_decaps_alg(
    const char *alg_name,
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *secret_key, size_t secret_key_len
) {
    OQS_KEM *kem = NULL;
    OqsBuffer *buf = NULL;
    OqsBuffer *result = NULL;

    if (!ciphertext || !secret_key) {
        goto cleanup;
    }

    kem = OQS_KEM_new(alg_name);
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

/* ── ML-DSA-65 (FIPS 204 Category 3 — Legacy Compat) ────────────────────── */

OqsKeyPair* oqs_ml_dsa65_keygen(void) {
    return oqs_sig_keygen_alg(OQS_SIG_alg_ml_dsa_65);
}

OqsBuffer* oqs_ml_dsa65_sign(
    const uint8_t *message, size_t message_len,
    const uint8_t *secret_key, size_t secret_key_len
) {
    return oqs_sig_sign_alg(OQS_SIG_alg_ml_dsa_65, message, message_len, secret_key, secret_key_len);
}

int oqs_ml_dsa65_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key, size_t public_key_len
) {
    return oqs_sig_verify_alg(OQS_SIG_alg_ml_dsa_65, message, message_len,
                              signature, signature_len, public_key, public_key_len);
}

/* ── ML-DSA-87 (FIPS 204 Category 5 — Default Routine Signature) ────────── */

OqsKeyPair* oqs_ml_dsa87_keygen(void) {
    return oqs_sig_keygen_alg(OQS_SIG_alg_ml_dsa_87);
}

OqsBuffer* oqs_ml_dsa87_sign(
    const uint8_t *message, size_t message_len,
    const uint8_t *secret_key, size_t secret_key_len
) {
    return oqs_sig_sign_alg(OQS_SIG_alg_ml_dsa_87, message, message_len, secret_key, secret_key_len);
}

int oqs_ml_dsa87_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key, size_t public_key_len
) {
    return oqs_sig_verify_alg(OQS_SIG_alg_ml_dsa_87, message, message_len,
                              signature, signature_len, public_key, public_key_len);
}

/* ── SLH-DSA-SHA2-128f (FIPS 205 — Cross-Family Step-Up Signature) ──────── */

OqsKeyPair* oqs_slh_dsa_sha2_128f_keygen(void) {
    return oqs_sig_keygen_alg(OQS_SIG_alg_slh_dsa_pure_sha2_128f);
}

OqsBuffer* oqs_slh_dsa_sha2_128f_sign(
    const uint8_t *message, size_t message_len,
    const uint8_t *secret_key, size_t secret_key_len
) {
    return oqs_sig_sign_alg(OQS_SIG_alg_slh_dsa_pure_sha2_128f, message, message_len, secret_key, secret_key_len);
}

int oqs_slh_dsa_sha2_128f_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key, size_t public_key_len
) {
    return oqs_sig_verify_alg(OQS_SIG_alg_slh_dsa_pure_sha2_128f, message, message_len,
                              signature, signature_len, public_key, public_key_len);
}

/* ── ML-KEM-768 (FIPS 203 Category 3 — Legacy Compat) ───────────────────── */

OqsKeyPair* oqs_ml_kem768_keygen(void) {
    return oqs_kem_keygen_alg(OQS_KEM_alg_ml_kem_768);
}

OqsEncapsResult* oqs_ml_kem768_encaps(
    const uint8_t *public_key, size_t public_key_len
) {
    return oqs_kem_encaps_alg(OQS_KEM_alg_ml_kem_768, public_key, public_key_len);
}

OqsBuffer* oqs_ml_kem768_decaps(
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *secret_key, size_t secret_key_len
) {
    return oqs_kem_decaps_alg(OQS_KEM_alg_ml_kem_768, ciphertext, ciphertext_len, secret_key, secret_key_len);
}

/* ── ML-KEM-1024 (FIPS 203 Category 5 — Default KEM) ────────────────────── */

OqsKeyPair* oqs_ml_kem1024_keygen(void) {
    return oqs_kem_keygen_alg(OQS_KEM_alg_ml_kem_1024);
}

OqsEncapsResult* oqs_ml_kem1024_encaps(
    const uint8_t *public_key, size_t public_key_len
) {
    return oqs_kem_encaps_alg(OQS_KEM_alg_ml_kem_1024, public_key, public_key_len);
}

OqsBuffer* oqs_ml_kem1024_decaps(
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *secret_key, size_t secret_key_len
) {
    return oqs_kem_decaps_alg(OQS_KEM_alg_ml_kem_1024, ciphertext, ciphertext_len, secret_key, secret_key_len);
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
