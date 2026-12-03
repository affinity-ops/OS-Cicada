/*
 * Cicada Aegis — liboqs JNI Bridge
 *
 * JNI native methods for ML-DSA-65 (FIPS 204) and ML-KEM-768 (FIPS 203)
 * called from MainActivity.kt via System.loadLibrary("oqs_jni").
 *
 * Build with CMake (via android/app/build.gradle.kts):
 *   android {
 *       externalNativeBuild {
 *           cmake { path = file("src/main/cpp/CMakeLists.txt") }
 *       }
 *   }
 *
 * Prerequisites:
 *   - liboqs cross-compiled for Android ARM64 (scripts/build_liboqs_android.sh)
 *   - liboqs.a in src/main/cpp/liboqs/lib/arm64-v8a/
 *   - liboqs headers in src/main/cpp/liboqs/include/oqs/
 *
 * Security invariants:
 *   - All fixed-size key, ciphertext, and signature lengths are validated
 *     before acquiring JNI array elements or invoking liboqs.
 *   - Every JNI call and native allocation is checked for NULL / pending
 *     exceptions before continuing.
 *   - Secret keys, shared secrets, and signature buffers are zero-wiped with
 *     OQS_MEM_cleanse() before free().
 *   - All JNI byte arrays are released with JNI_ABORT (no copy-back).
 */

#include <jni.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>

/*
 * JNI function name prefix for com.cicada.aegis.aegis_ciba_companion.MainActivity.
 * JNI encodes underscores in package names as _1, so:
 *   com.cicada.aegis.aegis_ciba_companion.MainActivity
 *   → Java_com_cicada_aegis_aegis_1ciba_1companion_MainActivity_<method>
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

/* ── ML-DSA-65 (FIPS 204) ───────────────────────────────────────────────── */

JNIEXPORT jbyteArray JNICALL
JNI_FN(nativeMlDsa65Sign)(
    JNIEnv *env, jclass cls,
    jbyteArray jmessage, jbyteArray jsecretKey
) {
    (void)cls;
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

    sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) {
        throw_exception(env, "java/lang/RuntimeException",
                        "Failed to initialize ML-DSA-65");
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
        throw_exception(env, "java/lang/IllegalArgumentException",
                        "Invalid ML-DSA-65 secret key length");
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
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate ML-DSA-65 signature buffer");
        goto cleanup;
    }

    if (OQS_SIG_sign(
            sig, signature, &sig_len,
            (const uint8_t *)msg, (size_t)msg_len,
            (const uint8_t *)sk
        ) != OQS_SUCCESS ||
        sig_len > sig->length_signature ||
        sig_len > (size_t)INT_MAX) {
        throw_exception(env, "java/lang/RuntimeException",
                        "ML-DSA-65 signing failed");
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

JNIEXPORT jboolean JNICALL
JNI_FN(nativeMlDsa65Verify)(
    JNIEnv *env, jclass cls,
    jbyteArray jmessage, jbyteArray jsignature, jbyteArray jpublicKey
) {
    (void)cls;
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

    sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) {
        throw_exception(env, "java/lang/RuntimeException",
                        "Failed to initialize ML-DSA-65");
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
    if (sig_len <= 0 || (size_t)sig_len > sig->length_signature) {
        throw_exception(env, "java/lang/IllegalArgumentException",
                        "Invalid ML-DSA-65 signature length");
        goto cleanup;
    }
    if (pk_len < 0 || (size_t)pk_len != sig->length_public_key) {
        throw_exception(env, "java/lang/IllegalArgumentException",
                        "Invalid ML-DSA-65 public key length");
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

JNIEXPORT jobjectArray JNICALL
JNI_FN(nativeMlDsa65Keygen)(JNIEnv *env, jclass cls) {
    (void)cls;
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

    sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    if (!sig) {
        throw_exception(env, "java/lang/RuntimeException",
                        "Failed to initialize ML-DSA-65");
        goto cleanup;
    }

    if (sig->length_public_key > (size_t)INT_MAX ||
        sig->length_secret_key > (size_t)INT_MAX) {
        throw_exception(env, "java/lang/RuntimeException",
                        "ML-DSA-65 key length exceeds JNI bounds");
        goto cleanup;
    }

    pk = (uint8_t *)malloc(sig->length_public_key);
    sk = (uint8_t *)malloc(sig->length_secret_key);
    if (!pk || !sk) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate ML-DSA-65 keypair buffers");
        goto cleanup;
    }

    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS) {
        throw_exception(env, "java/lang/RuntimeException",
                        "ML-DSA-65 keypair generation failed");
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

/* ── ML-KEM-768 (FIPS 203) ──────────────────────────────────────────────── */

JNIEXPORT jobjectArray JNICALL
JNI_FN(nativeMlKem768Encaps)(JNIEnv *env, jclass cls, jbyteArray jpublicKey) {
    (void)cls;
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

    kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) {
        throw_exception(env, "java/lang/RuntimeException",
                        "Failed to initialize ML-KEM-768");
        goto cleanup;
    }

    pk_len = (*env)->GetArrayLength(env, jpublicKey);
    if ((*env)->ExceptionCheck(env)) {
        goto cleanup;
    }
    if (pk_len < 0 || (size_t)pk_len != kem->length_public_key) {
        throw_exception(env, "java/lang/IllegalArgumentException",
                        "Invalid ML-KEM-768 public key length");
        goto cleanup;
    }

    if (kem->length_ciphertext > (size_t)INT_MAX ||
        kem->length_shared_secret > (size_t)INT_MAX) {
        throw_exception(env, "java/lang/RuntimeException",
                        "ML-KEM-768 output length exceeds JNI bounds");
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
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate ML-KEM-768 encapsulation buffers");
        goto cleanup;
    }

    if (OQS_KEM_encaps(kem, ct, ss, (const uint8_t *)pk) != OQS_SUCCESS) {
        throw_exception(env, "java/lang/RuntimeException",
                        "ML-KEM-768 encapsulation failed");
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

JNIEXPORT jbyteArray JNICALL
JNI_FN(nativeMlKem768Decaps)(
    JNIEnv *env, jclass cls,
    jbyteArray jciphertext, jbyteArray jsecretKey
) {
    (void)cls;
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

    kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) {
        throw_exception(env, "java/lang/RuntimeException",
                        "Failed to initialize ML-KEM-768");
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
        throw_exception(env, "java/lang/IllegalArgumentException",
                        "Invalid ML-KEM-768 ciphertext length");
        goto cleanup;
    }
    if (sk_len < 0 || (size_t)sk_len != kem->length_secret_key) {
        throw_exception(env, "java/lang/IllegalArgumentException",
                        "Invalid ML-KEM-768 secret key length");
        goto cleanup;
    }

    if (kem->length_shared_secret > (size_t)INT_MAX) {
        throw_exception(env, "java/lang/RuntimeException",
                        "ML-KEM-768 shared secret length exceeds JNI bounds");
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
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate ML-KEM-768 shared secret buffer");
        goto cleanup;
    }

    if (OQS_KEM_decaps(
            kem, ss,
            (const uint8_t *)ct, (const uint8_t *)sk
        ) != OQS_SUCCESS) {
        throw_exception(env, "java/lang/RuntimeException",
                        "ML-KEM-768 decapsulation failed");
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

JNIEXPORT jobjectArray JNICALL
JNI_FN(nativeMlKem768Keygen)(JNIEnv *env, jclass cls) {
    (void)cls;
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

    kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (!kem) {
        throw_exception(env, "java/lang/RuntimeException",
                        "Failed to initialize ML-KEM-768");
        goto cleanup;
    }

    if (kem->length_public_key > (size_t)INT_MAX ||
        kem->length_secret_key > (size_t)INT_MAX) {
        throw_exception(env, "java/lang/RuntimeException",
                        "ML-KEM-768 key length exceeds JNI bounds");
        goto cleanup;
    }

    pk = (uint8_t *)malloc(kem->length_public_key);
    sk = (uint8_t *)malloc(kem->length_secret_key);
    if (!pk || !sk) {
        throw_exception(env, "java/lang/OutOfMemoryError",
                        "Failed to allocate ML-KEM-768 keypair buffers");
        goto cleanup;
    }

    if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) {
        throw_exception(env, "java/lang/RuntimeException",
                        "ML-KEM-768 keypair generation failed");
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
