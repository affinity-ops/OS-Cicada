/*
 * Cicada Aegis — OQS C Bridge Header
 *
 * C interface to liboqs for crypto-agile post-quantum cryptography:
 *   - ML-DSA-87 (FIPS 204 Category 5 — default routine signature)
 *   - ML-DSA-65 (FIPS 204 Category 3 — backward-compatible legacy signature)
 *   - SLH-DSA-SHA2-128f (FIPS 205 — stateless hash-based cross-family step-up)
 *   - ML-KEM-1024 (FIPS 203 Category 5 — default KEM)
 *   - ML-KEM-768 (FIPS 203 Category 3 — backward-compatible legacy KEM)
 *
 * Called from AppDelegate.swift via the post_quantum platform channel.
 *
 * Prerequisites:
 *   - liboqs compiled as a static library for iOS (arm64) with:
 *       -DOQS_MINIMAL_BUILD="SIG_ml_dsa_65;SIG_ml_dsa_87;SIG_slh_dsa_pure_sha2_128f;KEM_ml_kem_768;KEM_ml_kem_1024"
 *   - liboqs.a linked in Xcode: Build Phases -> Link Binary With Libraries.
 *   - Header search path: $(PROJECT_DIR)/Runner/liboqs/include
 *
 * Include in Runner-Bridging-Header.h:
 *   #import "OqsBridge.h"
 */

#ifndef OqsBridge_h
#define OqsBridge_h

#include <stddef.h>
#include <stdint.h>

/* ── Result structures ──────────────────────────────────────────────────── */

typedef struct {
    uint8_t *data;
    size_t length;
} OqsBuffer;

typedef struct {
    uint8_t *public_key;
    size_t public_key_length;
    uint8_t *secret_key;
    size_t secret_key_length;
} OqsKeyPair;

typedef struct {
    uint8_t *ciphertext;
    size_t ciphertext_length;
    uint8_t *shared_secret;
    size_t shared_secret_length;
} OqsEncapsResult;

/* ── ML-DSA-65 (FIPS 204 Category 3 — Legacy Compat) ────────────────────── */

/// Generates an ML-DSA-65 key pair. Caller must free with oqs_free_keypair().
OqsKeyPair* oqs_ml_dsa65_keygen(void);

/// Signs a message with ML-DSA-65. Caller must free with oqs_free_buffer().
OqsBuffer* oqs_ml_dsa65_sign(
    const uint8_t *message, size_t message_len,
    const uint8_t *secret_key, size_t secret_key_len
);

/// Verifies an ML-DSA-65 signature. Returns 1 if valid, 0 if invalid.
int oqs_ml_dsa65_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key, size_t public_key_len
);

/* ── ML-DSA-87 (FIPS 204 Category 5 — Default Routine Signature) ────────── */

/// Generates an ML-DSA-87 key pair. Caller must free with oqs_free_keypair().
OqsKeyPair* oqs_ml_dsa87_keygen(void);

/// Signs a message with ML-DSA-87. Caller must free with oqs_free_buffer().
OqsBuffer* oqs_ml_dsa87_sign(
    const uint8_t *message, size_t message_len,
    const uint8_t *secret_key, size_t secret_key_len
);

/// Verifies an ML-DSA-87 signature. Returns 1 if valid, 0 if invalid.
int oqs_ml_dsa87_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key, size_t public_key_len
);

/* ── SLH-DSA-SHA2-128f (FIPS 205 — Cross-Family Step-Up Signature) ──────── */

/// Generates an SLH-DSA-SHA2-128f key pair. Caller must free with oqs_free_keypair().
OqsKeyPair* oqs_slh_dsa_sha2_128f_keygen(void);

/// Signs a message with SLH-DSA-SHA2-128f. Caller must free with oqs_free_buffer().
OqsBuffer* oqs_slh_dsa_sha2_128f_sign(
    const uint8_t *message, size_t message_len,
    const uint8_t *secret_key, size_t secret_key_len
);

/// Verifies an SLH-DSA-SHA2-128f signature. Returns 1 if valid, 0 if invalid.
int oqs_slh_dsa_sha2_128f_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *public_key, size_t public_key_len
);

/* ── ML-KEM-768 (FIPS 203 Category 3 — Legacy Compat) ───────────────────── */

/// Generates an ML-KEM-768 key pair. Caller must free with oqs_free_keypair().
OqsKeyPair* oqs_ml_kem768_keygen(void);

/// Encapsulates a shared secret using the ML-KEM-768 public key.
/// Caller must free with oqs_free_encaps().
OqsEncapsResult* oqs_ml_kem768_encaps(
    const uint8_t *public_key, size_t public_key_len
);

/// Decapsulates a shared secret using ML-KEM-768 secret key and ciphertext.
/// Caller must free with oqs_free_buffer().
OqsBuffer* oqs_ml_kem768_decaps(
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *secret_key, size_t secret_key_len
);

/* ── ML-KEM-1024 (FIPS 203 Category 5 — Default KEM) ────────────────────── */

/// Generates an ML-KEM-1024 key pair. Caller must free with oqs_free_keypair().
OqsKeyPair* oqs_ml_kem1024_keygen(void);

/// Encapsulates a shared secret using the ML-KEM-1024 public key.
/// Caller must free with oqs_free_encaps().
OqsEncapsResult* oqs_ml_kem1024_encaps(
    const uint8_t *public_key, size_t public_key_len
);

/// Decapsulates a shared secret using ML-KEM-1024 secret key and ciphertext.
/// Caller must free with oqs_free_buffer().
OqsBuffer* oqs_ml_kem1024_decaps(
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t *secret_key, size_t secret_key_len
);

/* ── Memory management ──────────────────────────────────────────────────── */

void oqs_free_buffer(OqsBuffer *buf);
void oqs_free_keypair(OqsKeyPair *kp);
void oqs_free_encaps(OqsEncapsResult *er);

#endif /* OqsBridge_h */
