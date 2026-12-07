/*
 * Cicada Aegis — liboqs JNI Bridge
 *
 * JNI native methods for post-quantum digital signatures and KEM:
 *   - ML-DSA-87 (FIPS 204 Category 5 — default routine signature)
 *   - ML-DSA-65 (FIPS 204 Category 3 — backward-compatible legacy signature)
 *   - SLH-DSA-SHA2-128f (FIPS 205 — stateless hash-based cross-family step-up)
 *   - ML-KEM-1024 (FIPS 203 Category 5 — default KEM)
 *   - ML-KEM-768 (FIPS 203 Category 3 — backward-compatible legacy KEM)
 *
 * Called from MainActivity.kt via System.loadLibrary("oqs_jni").
 *
 * Security invariants:
 *   - All fixed-size key, ciphertext, and signature lengths are validated
 *     (len == expected_len) before acquiring JNI array elements or invoking liboqs.
 *   - Every JNI call and native allocation is checked for NULL / pending
 *     exceptions before continuing.
 *   - Secret keys, shared secrets, and signature buffers are zero-wiped with
 *     OQS_MEM_cleanse() before free().
 *   - All JNI byte arrays are released with JNI_ABORT (no copy-back).
 */

#include <jni.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>

/*
 * JNI function name prefix for com.cicada.aegis.aegis_ciba_companion.MainActivity.
 * JNI encodes underscores in package names as _1, so:
 *   com.cicada.aegis.aegis_ciba_companion.MainActivity
 *   -> Java_com_cicada_aegis_aegis_1ciba_1companion_MainActivity_<method>
 */
#define JNI_FN(method) Java_com_cicada_aegis_aegis_1ciba_1companion_MainActivity_##method

static void throw_exception(JNIEnv *env, const char *class_name, const char *message) {
    if (!env || (*env)->ExceptionCheck(env)) {
        return;
    }
    jclass ex_cls = (*env)->FindClass(env, class_name);
    if (ex_cls != NULL) {
        (*env)->ThrowNew(env, ex_cls, message);
        (*env)->DeleteLocalRef(env, ex_cls);
    }
}

static void throw_exception_fmt(JNIEnv *env, const char *class_name, const char *fmt, const char *alg) {
    char msg[160];
    snprintf(msg, sizeof(msg), fmt, alg);
    throw_exception(env, class_name, msg);
}

/* ── Generic Hardened Signature Helpers ─────────────────────────────────── */

static jbyteArray jni_sig_sign(
    JNIEnv *env,
    const char *alg_name,
    const char *display_name,
    jbyteArray jmessage,
    jbyteArray jsecretKey
) {
    OQS_SIG *sig = NULL;
    jbyte *msg = NULL;
    jbyte *sk = NULL;
    uint8_t *signature = NULL;
    jbyteArray out = NULL;
    jbyteArray result = NULL;
    jsize msg_len = 0;
    jsize sk_len = 0;
    size_t sig_len = 0;

    if (!env) {
        return NULL;
    }
    if (!jmessage || !jsecretKey) {
        throw_exception(env, "java/lang/IllegalArgumentException",
                        "message and secretKey must not be null");
        goto cleanup;
    }

    sig = OQS_SIG_new(alg_name);
    if (!sig) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "Failed to initialize %s", display_name);
        goto cleanup;
    }

    msg_len = (*env)->GetArrayLength(env, jmessage);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }
    sk_len = (*env)->GetArrayLength(env, jsecretKey);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    if (msg_len < 0) {
        throw_exception(env, "java/lang/IllegalArgumentException",
                        "Invalid message length");
        goto cleanup;
    }
    if (sk_len < 0 || (size_t)sk_len != sig->length_secret_key) {
        throw_exception_fmt(env, "java/lang/IllegalArgumentException",
                            "Invalid %s secret key length", display_name);
        goto cleanup;
    }

    if (sig->length_signature == 0 || sig->length_signature > (size_t)INT_MAX) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "%s signature length exceeds JNI bounds", display_name);
        goto cleanup;
    }

    msg = (*env)->GetByteArrayElements(env, jmessage, NULL);
    if (!msg || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to access message byte array");
        goto cleanup;
    }
    sk = (*env)->GetByteArrayElements(env, jsecretKey, NULL);
    if (!sk || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to access secret key byte array");
        goto cleanup;
    }

    signature = (uint8_t *)malloc(sig->length_signature);
    if (!signature) {
        throw_exception_fmt(env, "java/lang/OutOfMemoryError",
                            "Failed to allocate %s signature buffer", display_name);
        goto cleanup;
    }

    if (OQS_SIG_sign(
            sig, signature, &sig_len,
            (const uint8_t *)msg, (size_t)msg_len,
            (const uint8_t *)sk
        ) != OQS_SUCCESS ||
        sig_len == 0 ||
        sig_len > sig->length_signature ||
        sig_len > (size_t)INT_MAX) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "%s signing failed", display_name);
        goto cleanup;
    }

    out = (*env)->NewByteArray(env, (jsize)sig_len);
    if (!out || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate Java signature byte array");
        goto cleanup;
    }
    (*env)->SetByteArrayRegion(env, out, 0, (jsize)sig_len, (const jbyte *)signature);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    result = out;
    out = NULL;

cleanup:
    if (sk != NULL) {
        (*env)->ReleaseByteArrayElements(env, jsecretKey, sk, JNI_ABORT);
    }
    if (msg != NULL) {
        (*env)->ReleaseByteArrayElements(env, jmessage, msg, JNI_ABORT);
    }
    if (signature != NULL) {
        OQS_MEM_cleanse(signature, sig->length_signature);
        free(signature);
    }
    if (out != NULL) {
        (*env)->DeleteLocalRef(env, out);
    }
    if (sig != NULL) {
        OQS_SIG_free(sig);
    }
    return result;
}

static jboolean jni_sig_verify(
    JNIEnv *env,
    const char *alg_name,
    const char *display_name,
    jbyteArray jmessage,
    jbyteArray jsignature,
    jbyteArray jpublicKey
) {
    OQS_SIG *sig = NULL;
    jbyte *msg = NULL;
    jbyte *sigbuf = NULL;
    jbyte *pk = NULL;
    jboolean result = JNI_FALSE;
    jsize msg_len = 0;
    jsize sig_len = 0;
    jsize pk_len = 0;

    if (!env) {
        return JNI_FALSE;
    }
    if (!jmessage || !jsignature || !jpublicKey) {
        throw_exception(env, "java/lang/IllegalArgumentException",
                        "message, signature, and publicKey must not be null");
        goto cleanup;
    }

    sig = OQS_SIG_new(alg_name);
    if (!sig) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "Failed to initialize %s", display_name);
        goto cleanup;
    }

    msg_len = (*env)->GetArrayLength(env, jmessage);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }
    sig_len = (*env)->GetArrayLength(env, jsignature);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }
    pk_len = (*env)->GetArrayLength(env, jpublicKey);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    if (msg_len < 0) {
        throw_exception(env, "java/lang/IllegalArgumentException",
                        "Invalid message length");
        goto cleanup;
    }
    /* FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) have exact fixed signature sizes. */
    if (sig_len <= 0 || (size_t)sig_len != sig->length_signature) {
        throw_exception_fmt(env, "java/lang/IllegalArgumentException",
                            "Invalid %s signature length", display_name);
        goto cleanup;
    }
    if (pk_len < 0 || (size_t)pk_len != sig->length_public_key) {
        throw_exception_fmt(env, "java/lang/IllegalArgumentException",
                            "Invalid %s public key length", display_name);
        goto cleanup;
    }

    msg = (*env)->GetByteArrayElements(env, jmessage, NULL);
    if (!msg || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to access message byte array");
        goto cleanup;
    }
    sigbuf = (*env)->GetByteArrayElements(env, jsignature, NULL);
    if (!sigbuf || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to access signature byte array");
        goto cleanup;
    }
    pk = (*env)->GetByteArrayElements(env, jpublicKey, NULL);
    if (!pk || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to access public key byte array");
        goto cleanup;
    }

    if (OQS_SIG_verify(
            sig,
            (const uint8_t *)msg, (size_t)msg_len,
            (const uint8_t *)sigbuf, (size_t)sig_len,
            (const uint8_t *)pk
        ) == OQS_SUCCESS) {
        result = JNI_TRUE;
    }

cleanup:
    if (pk != NULL) {
        (*env)->ReleaseByteArrayElements(env, jpublicKey, pk, JNI_ABORT);
    }
    if (sigbuf != NULL) {
        (*env)->ReleaseByteArrayElements(env, jsignature, sigbuf, JNI_ABORT);
    }
    if (msg != NULL) {
        (*env)->ReleaseByteArrayElements(env, jmessage, msg, JNI_ABORT);
    }
    if (sig != NULL) {
        OQS_SIG_free(sig);
    }
    return result;
}

static jobjectArray jni_sig_keygen(
    JNIEnv *env,
    const char *alg_name,
    const char *display_name
) {
    OQS_SIG *sig = NULL;
    uint8_t *pk = NULL;
    uint8_t *sk = NULL;
    jclass byteArrayClass = NULL;
    jobjectArray arr = NULL;
    jbyteArray jpk = NULL;
    jbyteArray jsk = NULL;
    jobjectArray result = NULL;

    if (!env) {
        return NULL;
    }

    sig = OQS_SIG_new(alg_name);
    if (!sig) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "Failed to initialize %s", display_name);
        goto cleanup;
    }

    if (sig->length_public_key > (size_t)INT_MAX ||
        sig->length_secret_key > (size_t)INT_MAX) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "%s key length exceeds JNI bounds", display_name);
        goto cleanup;
    }

    pk = (uint8_t *)malloc(sig->length_public_key);
    sk = (uint8_t *)malloc(sig->length_secret_key);
    if (!pk || !sk) {
        throw_exception_fmt(env, "java/lang/OutOfMemoryError",
                            "Failed to allocate %s keypair buffers", display_name);
        goto cleanup;
    }

    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "%s keypair generation failed", display_name);
        goto cleanup;
    }

    /* Return as Object[] { byte[] publicKey, byte[] secretKey } */
    byteArrayClass = (*env)->FindClass(env, "[B");
    if (!byteArrayClass || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/RuntimeException",
                        "Failed to resolve byte[] class");
        goto cleanup;
    }

    arr = (*env)->NewObjectArray(env, 2, byteArrayClass, NULL);
    if (!arr || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate keypair result array");
        goto cleanup;
    }

    jpk = (*env)->NewByteArray(env, (jsize)sig->length_public_key);
    if (!jpk || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate Java public key byte array");
        goto cleanup;
    }
    (*env)->SetByteArrayRegion(env, jpk, 0, (jsize)sig->length_public_key, (const jbyte *)pk);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    jsk = (*env)->NewByteArray(env, (jsize)sig->length_secret_key);
    if (!jsk || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate Java secret key byte array");
        goto cleanup;
    }
    (*env)->SetByteArrayRegion(env, jsk, 0, (jsize)sig->length_secret_key, (const jbyte *)sk);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    (*env)->SetObjectArrayElement(env, arr, 0, jpk);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }
    (*env)->SetObjectArrayElement(env, arr, 1, jsk);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    result = arr;
    arr = NULL;

cleanup:
    if (jsk != NULL) {
        (*env)->DeleteLocalRef(env, jsk);
    }
    if (jpk != NULL) {
        (*env)->DeleteLocalRef(env, jpk);
    }
    if (arr != NULL) {
        (*env)->DeleteLocalRef(env, arr);
    }
    if (byteArrayClass != NULL) {
        (*env)->DeleteLocalRef(env, byteArrayClass);
    }
    if (sk != NULL) {
        OQS_MEM_cleanse(sk, sig->length_secret_key);
        free(sk);
    }
    if (pk != NULL) {
        free(pk);
    }
    if (sig != NULL) {
        OQS_SIG_free(sig);
    }
    return result;
}

/* ── Generic Hardened KEM Helpers ───────────────────────────────────────── */

static jobjectArray jni_kem_encaps(
    JNIEnv *env,
    const char *alg_name,
    const char *display_name,
    jbyteArray jpublicKey
) {
    OQS_KEM *kem = NULL;
    jbyte *pk = NULL;
    uint8_t *ct = NULL;
    uint8_t *ss = NULL;
    jclass byteArrayClass = NULL;
    jobjectArray arr = NULL;
    jbyteArray jct = NULL;
    jbyteArray jss = NULL;
    jobjectArray result = NULL;
    jsize pk_len = 0;

    if (!env) {
        return NULL;
    }
    if (!jpublicKey) {
        throw_exception(env, "java/lang/IllegalArgumentException",
                        "publicKey must not be null");
        goto cleanup;
    }

    kem = OQS_KEM_new(alg_name);
    if (!kem) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "Failed to initialize %s", display_name);
        goto cleanup;
    }

    pk_len = (*env)->GetArrayLength(env, jpublicKey);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }
    if (pk_len < 0 || (size_t)pk_len != kem->length_public_key) {
        throw_exception_fmt(env, "java/lang/IllegalArgumentException",
                            "Invalid %s public key length", display_name);
        goto cleanup;
    }

    if (kem->length_ciphertext > (size_t)INT_MAX ||
        kem->length_shared_secret > (size_t)INT_MAX) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "%s output length exceeds JNI bounds", display_name);
        goto cleanup;
    }

    pk = (*env)->GetByteArrayElements(env, jpublicKey, NULL);
    if (!pk || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to access public key byte array");
        goto cleanup;
    }

    ct = (uint8_t *)malloc(kem->length_ciphertext);
    ss = (uint8_t *)malloc(kem->length_shared_secret);
    if (!ct || !ss) {
        throw_exception_fmt(env, "java/lang/OutOfMemoryError",
                            "Failed to allocate %s encapsulation buffers", display_name);
        goto cleanup;
    }

    if (OQS_KEM_encaps(kem, ct, ss, (const uint8_t *)pk) != OQS_SUCCESS) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "%s encapsulation failed", display_name);
        goto cleanup;
    }

    byteArrayClass = (*env)->FindClass(env, "[B");
    if (!byteArrayClass || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/RuntimeException",
                        "Failed to resolve byte[] class");
        goto cleanup;
    }

    arr = (*env)->NewObjectArray(env, 2, byteArrayClass, NULL);
    if (!arr || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate encapsulation result array");
        goto cleanup;
    }

    jct = (*env)->NewByteArray(env, (jsize)kem->length_ciphertext);
    if (!jct || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate Java ciphertext byte array");
        goto cleanup;
    }
    (*env)->SetByteArrayRegion(env, jct, 0, (jsize)kem->length_ciphertext, (const jbyte *)ct);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    jss = (*env)->NewByteArray(env, (jsize)kem->length_shared_secret);
    if (!jss || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate Java shared secret byte array");
        goto cleanup;
    }
    (*env)->SetByteArrayRegion(env, jss, 0, (jsize)kem->length_shared_secret, (const jbyte *)ss);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    (*env)->SetObjectArrayElement(env, arr, 0, jct);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }
    (*env)->SetObjectArrayElement(env, arr, 1, jss);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    result = arr;
    arr = NULL;

cleanup:
    if (jss != NULL) {
        (*env)->DeleteLocalRef(env, jss);
    }
    if (jct != NULL) {
        (*env)->DeleteLocalRef(env, jct);
    }
    if (arr != NULL) {
        (*env)->DeleteLocalRef(env, arr);
    }
    if (byteArrayClass != NULL) {
        (*env)->DeleteLocalRef(env, byteArrayClass);
    }
    if (pk != NULL) {
        (*env)->ReleaseByteArrayElements(env, jpublicKey, pk, JNI_ABORT);
    }
    if (ss != NULL) {
        OQS_MEM_cleanse(ss, kem->length_shared_secret);
        free(ss);
    }
    if (ct != NULL) {
        free(ct);
    }
    if (kem != NULL) {
        OQS_KEM_free(kem);
    }
    return result;
}

static jbyteArray jni_kem_decaps(
    JNIEnv *env,
    const char *alg_name,
    const char *display_name,
    jbyteArray jciphertext,
    jbyteArray jsecretKey
) {
    OQS_KEM *kem = NULL;
    jbyte *ct = NULL;
    jbyte *sk = NULL;
    uint8_t *ss = NULL;
    jbyteArray out = NULL;
    jbyteArray result = NULL;
    jsize ct_len = 0;
    jsize sk_len = 0;

    if (!env) {
        return NULL;
    }
    if (!jciphertext || !jsecretKey) {
        throw_exception(env, "java/lang/IllegalArgumentException",
                        "ciphertext and secretKey must not be null");
        goto cleanup;
    }

    kem = OQS_KEM_new(alg_name);
    if (!kem) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "Failed to initialize %s", display_name);
        goto cleanup;
    }

    ct_len = (*env)->GetArrayLength(env, jciphertext);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }
    sk_len = (*env)->GetArrayLength(env, jsecretKey);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    if (ct_len < 0 || (size_t)ct_len != kem->length_ciphertext) {
        throw_exception_fmt(env, "java/lang/IllegalArgumentException",
                            "Invalid %s ciphertext length", display_name);
        goto cleanup;
    }
    if (sk_len < 0 || (size_t)sk_len != kem->length_secret_key) {
        throw_exception_fmt(env, "java/lang/IllegalArgumentException",
                            "Invalid %s secret key length", display_name);
        goto cleanup;
    }

    if (kem->length_shared_secret > (size_t)INT_MAX) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "%s shared secret length exceeds JNI bounds", display_name);
        goto cleanup;
    }

    ct = (*env)->GetByteArrayElements(env, jciphertext, NULL);
    if (!ct || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to access ciphertext byte array");
        goto cleanup;
    }
    sk = (*env)->GetByteArrayElements(env, jsecretKey, NULL);
    if (!sk || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to access secret key byte array");
        goto cleanup;
    }

    ss = (uint8_t *)malloc(kem->length_shared_secret);
    if (!ss) {
        throw_exception_fmt(env, "java/lang/OutOfMemoryError",
                            "Failed to allocate %s shared secret buffer", display_name);
        goto cleanup;
    }

    if (OQS_KEM_decaps(
            kem, ss,
            (const uint8_t *)ct, (const uint8_t *)sk
        ) != OQS_SUCCESS) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "%s decapsulation failed", display_name);
        goto cleanup;
    }

    out = (*env)->NewByteArray(env, (jsize)kem->length_shared_secret);
    if (!out || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate Java shared secret byte array");
        goto cleanup;
    }
    (*env)->SetByteArrayRegion(env, out, 0, (jsize)kem->length_shared_secret, (const jbyte *)ss);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    result = out;
    out = NULL;

cleanup:
    if (out != NULL) {
        (*env)->DeleteLocalRef(env, out);
    }
    if (sk != NULL) {
        (*env)->ReleaseByteArrayElements(env, jsecretKey, sk, JNI_ABORT);
    }
    if (ct != NULL) {
        (*env)->ReleaseByteArrayElements(env, jciphertext, ct, JNI_ABORT);
    }
    if (ss != NULL) {
        OQS_MEM_cleanse(ss, kem->length_shared_secret);
        free(ss);
    }
    if (kem != NULL) {
        OQS_KEM_free(kem);
    }
    return result;
}

static jobjectArray jni_kem_keygen(
    JNIEnv *env,
    const char *alg_name,
    const char *display_name
) {
    OQS_KEM *kem = NULL;
    uint8_t *pk = NULL;
    uint8_t *sk = NULL;
    jclass byteArrayClass = NULL;
    jobjectArray arr = NULL;
    jbyteArray jpk = NULL;
    jbyteArray jsk = NULL;
    jobjectArray result = NULL;

    if (!env) {
        return NULL;
    }

    kem = OQS_KEM_new(alg_name);
    if (!kem) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "Failed to initialize %s", display_name);
        goto cleanup;
    }

    if (kem->length_public_key > (size_t)INT_MAX ||
        kem->length_secret_key > (size_t)INT_MAX) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "%s key length exceeds JNI bounds", display_name);
        goto cleanup;
    }

    pk = (uint8_t *)malloc(kem->length_public_key);
    sk = (uint8_t *)malloc(kem->length_secret_key);
    if (!pk || !sk) {
        throw_exception_fmt(env, "java/lang/OutOfMemoryError",
                            "Failed to allocate %s keypair buffers", display_name);
        goto cleanup;
    }

    if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) {
        throw_exception_fmt(env, "java/lang/RuntimeException",
                            "%s keypair generation failed", display_name);
        goto cleanup;
    }

    byteArrayClass = (*env)->FindClass(env, "[B");
    if (!byteArrayClass || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/RuntimeException",
                        "Failed to resolve byte[] class");
        goto cleanup;
    }

    arr = (*env)->NewObjectArray(env, 2, byteArrayClass, NULL);
    if (!arr || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate keypair result array");
        goto cleanup;
    }

    jpk = (*env)->NewByteArray(env, (jsize)kem->length_public_key);
    if (!jpk || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate Java public key byte array");
        goto cleanup;
    }
    (*env)->SetByteArrayRegion(env, jpk, 0, (jsize)kem->length_public_key, (const jbyte *)pk);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    jsk = (*env)->NewByteArray(env, (jsize)kem->length_secret_key);
    if (!jsk || (*env)->ExceptionCheck(env)) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate Java secret key byte array");
        goto cleanup;
    }
    (*env)->SetByteArrayRegion(env, jsk, 0, (jsize)kem->length_secret_key, (const jbyte *)sk);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    (*env)->SetObjectArrayElement(env, arr, 0, jpk);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }
    (*env)->SetObjectArrayElement(env, arr, 1, jsk);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }

    result = arr;
    arr = NULL;

cleanup:
    if (jsk != NULL) {
        (*env)->DeleteLocalRef(env, jsk);
    }
    if (jpk != NULL) {
        (*env)->DeleteLocalRef(env, jpk);
    }
    if (arr != NULL) {
        (*env)->DeleteLocalRef(env, arr);
    }
    if (byteArrayClass != NULL) {
        (*env)->DeleteLocalRef(env, byteArrayClass);
    }
    if (sk != NULL) {
        OQS_MEM_cleanse(sk, kem->length_secret_key);
        free(sk);
    }
    if (pk != NULL) {
        free(pk);
    }
    if (kem != NULL) {
        OQS_KEM_free(kem);
    }
    return result;
}

/* ── ML-DSA-65 (FIPS 204 Category 3 — Legacy Backward Compatibility) ────── */

JNIEXPORT jbyteArray JNICALL
JNI_FN(nativeMlDsa65Sign)(
    JNIEnv *env, jclass cls,
    jbyteArray jmessage, jbyteArray jsecretKey
) {
    (void)cls;
    return jni_sig_sign(env, OQS_SIG_alg_ml_dsa_65, "ML-DSA-65", jmessage, jsecretKey);
}

JNIEXPORT jboolean JNICALL
JNI_FN(nativeMlDsa65Verify)(
    JNIEnv *env, jclass cls,
    jbyteArray jmessage, jbyteArray jsignature, jbyteArray jpublicKey
) {
    (void)cls;
    return jni_sig_verify(env, OQS_SIG_alg_ml_dsa_65, "ML-DSA-65", jmessage, jsignature, jpublicKey);
}

JNIEXPORT jobjectArray JNICALL
JNI_FN(nativeMlDsa65Keygen)(JNIEnv *env, jclass cls) {
    (void)cls;
    return jni_sig_keygen(env, OQS_SIG_alg_ml_dsa_65, "ML-DSA-65");
}

/* ── ML-DSA-87 (FIPS 204 Category 5 — Default Routine Signature) ────────── */

JNIEXPORT jbyteArray JNICALL
JNI_FN(nativeMlDsa87Sign)(
    JNIEnv *env, jclass cls,
    jbyteArray jmessage, jbyteArray jsecretKey
) {
    (void)cls;
    return jni_sig_sign(env, OQS_SIG_alg_ml_dsa_87, "ML-DSA-87", jmessage, jsecretKey);
}

JNIEXPORT jboolean JNICALL
JNI_FN(nativeMlDsa87Verify)(
    JNIEnv *env, jclass cls,
    jbyteArray jmessage, jbyteArray jsignature, jbyteArray jpublicKey
) {
    (void)cls;
    return jni_sig_verify(env, OQS_SIG_alg_ml_dsa_87, "ML-DSA-87", jmessage, jsignature, jpublicKey);
}

JNIEXPORT jobjectArray JNICALL
JNI_FN(nativeMlDsa87Keygen)(JNIEnv *env, jclass cls) {
    (void)cls;
    return jni_sig_keygen(env, OQS_SIG_alg_ml_dsa_87, "ML-DSA-87");
}

/* ── SLH-DSA-SHA2-128f (FIPS 205 — Stateless Hash-Based Step-Up) ────────── */

JNIEXPORT jbyteArray JNICALL
JNI_FN(nativeSlhDsaSha2128fSign)(
    JNIEnv *env, jclass cls,
    jbyteArray jmessage, jbyteArray jsecretKey
) {
    (void)cls;
    return jni_sig_sign(env, OQS_SIG_alg_slh_dsa_pure_sha2_128f, "SLH-DSA-SHA2-128f", jmessage, jsecretKey);
}

JNIEXPORT jboolean JNICALL
JNI_FN(nativeSlhDsaSha2128fVerify)(
    JNIEnv *env, jclass cls,
    jbyteArray jmessage, jbyteArray jsignature, jbyteArray jpublicKey
) {
    (void)cls;
    return jni_sig_verify(env, OQS_SIG_alg_slh_dsa_pure_sha2_128f, "SLH-DSA-SHA2-128f", jmessage, jsignature, jpublicKey);
}

JNIEXPORT jobjectArray JNICALL
JNI_FN(nativeSlhDsaSha2128fKeygen)(JNIEnv *env, jclass cls) {
    (void)cls;
    return jni_sig_keygen(env, OQS_SIG_alg_slh_dsa_pure_sha2_128f, "SLH-DSA-SHA2-128f");
}

/* ── ML-KEM-768 (FIPS 203 Category 3 — Legacy Backward Compatibility) ───── */

JNIEXPORT jobjectArray JNICALL
JNI_FN(nativeMlKem768Encaps)(JNIEnv *env, jclass cls, jbyteArray jpublicKey) {
    (void)cls;
    return jni_kem_encaps(env, OQS_KEM_alg_ml_kem_768, "ML-KEM-768", jpublicKey);
}

JNIEXPORT jbyteArray JNICALL
JNI_FN(nativeMlKem768Decaps)(
    JNIEnv *env, jclass cls,
    jbyteArray jciphertext, jbyteArray jsecretKey
) {
    (void)cls;
    return jni_kem_decaps(env, OQS_KEM_alg_ml_kem_768, "ML-KEM-768", jciphertext, jsecretKey);
}

JNIEXPORT jobjectArray JNICALL
JNI_FN(nativeMlKem768Keygen)(JNIEnv *env, jclass cls) {
    (void)cls;
    return jni_kem_keygen(env, OQS_KEM_alg_ml_kem_768, "ML-KEM-768");
}

/* ── ML-KEM-1024 (FIPS 203 Category 5 — Default KEM) ────────────────────── */

JNIEXPORT jobjectArray JNICALL
JNI_FN(nativeMlKem1024Encaps)(JNIEnv *env, jclass cls, jbyteArray jpublicKey) {
    (void)cls;
    return jni_kem_encaps(env, OQS_KEM_alg_ml_kem_1024, "ML-KEM-1024", jpublicKey);
}

JNIEXPORT jbyteArray JNICALL
JNI_FN(nativeMlKem1024Decaps)(
    JNIEnv *env, jclass cls,
    jbyteArray jciphertext, jbyteArray jsecretKey
) {
    (void)cls;
    return jni_kem_decaps(env, OQS_KEM_alg_ml_kem_1024, "ML-KEM-1024", jciphertext, jsecretKey);
}

JNIEXPORT jobjectArray JNICALL
JNI_FN(nativeMlKem1024Keygen)(JNIEnv *env, jclass cls) {
    (void)cls;
    return jni_kem_keygen(env, OQS_KEM_alg_ml_kem_1024, "ML-KEM-1024");
}
