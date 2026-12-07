/*
 * Security regression & crypto-agility test suite for:
 *   - Ciba_Flutter_App/android/app/src/main/cpp/oqs_jni.c
 *   - Ciba_Flutter_App/ios/Runner/OqsBridge.c
 *
 * Covers all 5 supported algorithms across Android JNI and iOS C bridges:
 *   - ML-DSA-65 (FIPS 204 Category 3 — legacy compat)
 *   - ML-DSA-87 (FIPS 204 Category 5 — default routine signature)
 *   - SLH-DSA-SHA2-128f (FIPS 205 — stateless hash-based step-up signature)
 *   - ML-KEM-768 (FIPS 203 Category 3 — legacy compat)
 *   - ML-KEM-1024 (FIPS 203 Category 5 — default KEM)
 *
 * Verifies all mandatory C/JNI security invariants:
 *   1. Exact input length validation (short, 0, exact-1, exact+1, oversized)
 *      BEFORE GetByteArrayElements / native allocation / liboqs invocation.
 *   2. Non-NULL pointer & JNI NULL / ExceptionCheck discipline on every call.
 *   3. Checked malloc()/calloc() and OQS_*_new() with fault injection.
 *   4. Unified goto cleanup with JNI_ABORT release and OQS_MEM_cleanse() wipe.
 *   5. Zero leaks of OQS_SIG, OQS_KEM, native heap allocations, or JNI array pins.
 *
 * Build and run (OpenJDK):
 *   gcc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -g \
 *     -I"${JAVA_HOME}/include" -I"${JAVA_HOME}/include/linux" \
 *     -I"Ciba_Flutter_App/android/app/src/main/cpp/liboqs/include" \
 *     -I"Ciba_Flutter_App/ios/Runner" \
 *     "Ciba_Flutter_App/test/native/test_oqs_bridges.c" \
 *     -o /tmp/test_oqs_bridges && /tmp/test_oqs_bridges
 *
 * Build and run (macOS with Android NDK jni.h):
 *   clang -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -g \
 *     -idirafter "${ANDROID_NDK}/toolchains/llvm/prebuilt/darwin-x86_64/sysroot/usr/include" \
 *     -I"Ciba_Flutter_App/android/app/src/main/cpp/liboqs/include" \
 *     -I"Ciba_Flutter_App/ios/Runner" \
 *     "Ciba_Flutter_App/test/native/test_oqs_bridges.c" \
 *     -o /tmp/test_oqs_bridges && /tmp/test_oqs_bridges
 */

#include <assert.h>
#include <jni.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <oqs/oqs.h>
#include "OqsBridge.h"

/* Support both OpenJDK (struct JNINativeInterface_) and Android NDK (struct JNINativeInterface). */
#ifdef _JAVASOFT_JNI_H_
typedef struct JNINativeInterface_ TestJniNativeInterface;
#else
typedef struct JNINativeInterface TestJniNativeInterface;
#endif

/* ── Tracked Allocator for OOM Fault Injection & Leak Detection ─────────── */

static int g_alloc_calls = 0;
static int g_fail_alloc_on = 0; /* 1-based call index to fail; 0 = disabled */
static int g_active_allocs = 0;

static void *test_malloc(size_t size) {
    g_alloc_calls++;
    if (g_fail_alloc_on > 0 && g_alloc_calls == g_fail_alloc_on) {
        return NULL;
    }
    void *p = malloc(size == 0 ? 1 : size);
    if (p != NULL) {
        g_active_allocs++;
    }
    return p;
}

static void *test_calloc(size_t nmemb, size_t size) {
    g_alloc_calls++;
    if (g_fail_alloc_on > 0 && g_alloc_calls == g_fail_alloc_on) {
        return NULL;
    }
    void *p = calloc(nmemb == 0 ? 1 : nmemb, size == 0 ? 1 : size);
    if (p != NULL) {
        g_active_allocs++;
    }
    return p;
}

static void test_free(void *ptr) {
    if (ptr != NULL) {
        assert(g_active_allocs > 0 && "Double free or mismatched free detected");
        g_active_allocs--;
        free(ptr);
    }
}

/* ── Instrumented Mock liboqs (Crypto-Agile Multi-Algorithm) ────────────── */

static int g_sig_new_calls = 0;
static int g_sig_free_calls = 0;
static int g_sig_keypair_calls = 0;
static int g_sig_sign_calls = 0;
static int g_sig_verify_calls = 0;

static int g_kem_new_calls = 0;
static int g_kem_free_calls = 0;
static int g_kem_keypair_calls = 0;
static int g_kem_encaps_calls = 0;
static int g_kem_decaps_calls = 0;

static int g_cleanse_calls = 0;
static size_t g_cleanse_bytes = 0;

static bool g_fail_sig_new = false;
static bool g_fail_sig_keypair = false;
static bool g_fail_sig_sign = false;
static bool g_fail_sig_verify = false;

static bool g_fail_kem_new = false;
static bool g_fail_kem_keypair = false;
static bool g_fail_kem_encaps = false;
static bool g_fail_kem_decaps = false;

OQS_SIG *OQS_SIG_new(const char *method_name) {
    assert(method_name != NULL);
    if (g_fail_sig_new) {
        return NULL;
    }
    OQS_SIG *sig = (OQS_SIG *)calloc(1, sizeof(OQS_SIG));
    assert(sig != NULL);

    if (strcmp(method_name, OQS_SIG_alg_ml_dsa_65) == 0) {
        sig->method_name = OQS_SIG_alg_ml_dsa_65;
        sig->length_public_key = OQS_SIG_ml_dsa_65_length_public_key; /* 1952 */
        sig->length_secret_key = OQS_SIG_ml_dsa_65_length_secret_key; /* 4032 */
        sig->length_signature = OQS_SIG_ml_dsa_65_length_signature;   /* 3309 */
    } else if (strcmp(method_name, OQS_SIG_alg_ml_dsa_87) == 0) {
        sig->method_name = OQS_SIG_alg_ml_dsa_87;
        sig->length_public_key = OQS_SIG_ml_dsa_87_length_public_key; /* 2592 */
        sig->length_secret_key = OQS_SIG_ml_dsa_87_length_secret_key; /* 4896 */
        sig->length_signature = OQS_SIG_ml_dsa_87_length_signature;   /* 4627 */
    } else if (strcmp(method_name, OQS_SIG_alg_slh_dsa_pure_sha2_128f) == 0) {
        sig->method_name = OQS_SIG_alg_slh_dsa_pure_sha2_128f;
        sig->length_public_key = OQS_SIG_slh_dsa_pure_sha2_128f_length_public_key; /* 32 */
        sig->length_secret_key = OQS_SIG_slh_dsa_pure_sha2_128f_length_secret_key; /* 64 */
        sig->length_signature = OQS_SIG_slh_dsa_pure_sha2_128f_length_signature;   /* 17088 */
    } else {
        fprintf(stderr, "Unexpected OQS_SIG algorithm requested: %s\n", method_name);
        free(sig);
        abort();
    }

    g_sig_new_calls++;
    return sig;
}

void OQS_SIG_free(OQS_SIG *sig) {
    if (sig != NULL) {
        g_sig_free_calls++;
        free(sig);
    }
}

OQS_STATUS OQS_SIG_keypair(const OQS_SIG *sig, uint8_t *public_key, uint8_t *secret_key) {
    assert(sig != NULL);
    assert(public_key != NULL && "NULL public_key passed to OQS_SIG_keypair");
    assert(secret_key != NULL && "NULL secret_key passed to OQS_SIG_keypair");
    g_sig_keypair_calls++;
    memset(public_key, 0xA1, sig->length_public_key);
    memset(secret_key, 0xB2, sig->length_secret_key);
    return g_fail_sig_keypair ? OQS_ERROR : OQS_SUCCESS;
}

OQS_STATUS OQS_SIG_sign(const OQS_SIG *sig, uint8_t *signature, size_t *signature_len,
                        const uint8_t *message, size_t message_len, const uint8_t *secret_key) {
    assert(sig != NULL);
    assert(signature != NULL && "NULL signature passed to OQS_SIG_sign");
    assert(signature_len != NULL);
    assert(message != NULL && "NULL message passed to OQS_SIG_sign");
    assert(secret_key != NULL && "NULL secret_key passed to OQS_SIG_sign");
    (void)message_len;
    g_sig_sign_calls++;
    /* Read last byte of secret_key so ASan catches any under-sized buffer. */
    volatile uint8_t probe = secret_key[sig->length_secret_key - 1];
    (void)probe;
    memset(signature, 0xC3, sig->length_signature);
    if (g_fail_sig_sign) {
        *signature_len = 0;
        return OQS_ERROR;
    }
    *signature_len = sig->length_signature;
    return OQS_SUCCESS;
}

OQS_STATUS OQS_SIG_verify(const OQS_SIG *sig, const uint8_t *message, size_t message_len,
                          const uint8_t *signature, size_t signature_len, const uint8_t *public_key) {
    assert(sig != NULL);
    assert(message != NULL && "NULL message passed to OQS_SIG_verify");
    assert(signature != NULL && "NULL signature passed to OQS_SIG_verify");
    assert(public_key != NULL && "NULL public_key passed to OQS_SIG_verify");
    (void)message_len;
    g_sig_verify_calls++;
    /* Read last bytes so ASan catches any under-sized buffer. */
    volatile uint8_t probe_pk = public_key[sig->length_public_key - 1];
    volatile uint8_t probe_sig = signature[sig->length_signature - 1];
    (void)probe_pk;
    (void)probe_sig;
    if (g_fail_sig_verify || signature_len != sig->length_signature) {
        return OQS_ERROR;
    }
    return OQS_SUCCESS;
}

OQS_KEM *OQS_KEM_new(const char *method_name) {
    assert(method_name != NULL);
    if (g_fail_kem_new) {
        return NULL;
    }
    OQS_KEM *kem = (OQS_KEM *)calloc(1, sizeof(OQS_KEM));
    assert(kem != NULL);

    if (strcmp(method_name, OQS_KEM_alg_ml_kem_768) == 0) {
        kem->method_name = OQS_KEM_alg_ml_kem_768;
        kem->length_public_key = OQS_KEM_ml_kem_768_length_public_key;       /* 1184 */
        kem->length_secret_key = OQS_KEM_ml_kem_768_length_secret_key;       /* 2400 */
        kem->length_ciphertext = OQS_KEM_ml_kem_768_length_ciphertext;       /* 1088 */
        kem->length_shared_secret = OQS_KEM_ml_kem_768_length_shared_secret; /* 32 */
    } else if (strcmp(method_name, OQS_KEM_alg_ml_kem_1024) == 0) {
        kem->method_name = OQS_KEM_alg_ml_kem_1024;
        kem->length_public_key = OQS_KEM_ml_kem_1024_length_public_key;       /* 1568 */
        kem->length_secret_key = OQS_KEM_ml_kem_1024_length_secret_key;       /* 3168 */
        kem->length_ciphertext = OQS_KEM_ml_kem_1024_length_ciphertext;       /* 1568 */
        kem->length_shared_secret = OQS_KEM_ml_kem_1024_length_shared_secret; /* 32 */
    } else {
        fprintf(stderr, "Unexpected OQS_KEM algorithm requested: %s\n", method_name);
        free(kem);
        abort();
    }

    g_kem_new_calls++;
    return kem;
}

void OQS_KEM_free(OQS_KEM *kem) {
    if (kem != NULL) {
        g_kem_free_calls++;
        free(kem);
    }
}

OQS_STATUS OQS_KEM_keypair(const OQS_KEM *kem, uint8_t *public_key, uint8_t *secret_key) {
    assert(kem != NULL);
    assert(public_key != NULL && "NULL public_key passed to OQS_KEM_keypair");
    assert(secret_key != NULL && "NULL secret_key passed to OQS_KEM_keypair");
    g_kem_keypair_calls++;
    memset(public_key, 0xD4, kem->length_public_key);
    memset(secret_key, 0xE5, kem->length_secret_key);
    return g_fail_kem_keypair ? OQS_ERROR : OQS_SUCCESS;
}

OQS_STATUS OQS_KEM_encaps(const OQS_KEM *kem, uint8_t *ciphertext, uint8_t *shared_secret,
                          const uint8_t *public_key) {
    assert(kem != NULL);
    assert(ciphertext != NULL && "NULL ciphertext passed to OQS_KEM_encaps");
    assert(shared_secret != NULL && "NULL shared_secret passed to OQS_KEM_encaps");
    assert(public_key != NULL && "NULL public_key passed to OQS_KEM_encaps");
    g_kem_encaps_calls++;
    volatile uint8_t probe = public_key[kem->length_public_key - 1];
    (void)probe;
    memset(ciphertext, 0xF6, kem->length_ciphertext);
    memset(shared_secret, 0x17, kem->length_shared_secret);
    return g_fail_kem_encaps ? OQS_ERROR : OQS_SUCCESS;
}

OQS_STATUS OQS_KEM_decaps(const OQS_KEM *kem, uint8_t *shared_secret,
                          const uint8_t *ciphertext, const uint8_t *secret_key) {
    assert(kem != NULL);
    assert(shared_secret != NULL && "NULL shared_secret passed to OQS_KEM_decaps");
    assert(ciphertext != NULL && "NULL ciphertext passed to OQS_KEM_decaps");
    assert(secret_key != NULL && "NULL secret_key passed to OQS_KEM_decaps");
    g_kem_decaps_calls++;
    volatile uint8_t probe_ct = ciphertext[kem->length_ciphertext - 1];
    volatile uint8_t probe_sk = secret_key[kem->length_secret_key - 1];
    (void)probe_ct;
    (void)probe_sk;
    memset(shared_secret, 0x28, kem->length_shared_secret);
    return g_fail_kem_decaps ? OQS_ERROR : OQS_SUCCESS;
}

void OQS_MEM_cleanse(void *ptr, size_t len) {
    assert(ptr != NULL && "NULL pointer passed to OQS_MEM_cleanse");
    g_cleanse_calls++;
    g_cleanse_bytes += len;
    memset(ptr, 0, len);
}

/* ── Strict Mock JNIEnv with Fault Injection ────────────────────────────── */

typedef enum {
    OBJ_CLASS,
    OBJ_BYTE_ARRAY,
    OBJ_OBJECT_ARRAY
} MockObjKind;

typedef struct MockObj {
    MockObjKind kind;
    char name[64];
    jsize len;
    jbyte *bytes;
    struct MockObj **elems;
    int ref_deleted;
    struct MockObj *next;
} MockObj;

typedef struct {
    bool exception_pending;
    char exception_class[128];
    char exception_msg[256];

    int get_len_calls;
    int get_elems_calls;
    int release_elems_calls;
    int find_class_calls;
    int new_obj_array_calls;
    int new_byte_array_calls;
    int set_byte_region_calls;
    int set_obj_elem_calls;

    int fail_get_len_on;
    int fail_get_elems_on;
    int fail_find_class_on;
    int fail_new_obj_array_on;
    int fail_new_byte_array_on;
    int fail_set_byte_region_on;
    int fail_set_obj_elem_on;

    MockObj *allocated_objs;
} MockJniState;

static MockJniState g_jni;

static void mock_jni_assert_no_pending_exception(const char *fn_name) {
    if (g_jni.exception_pending) {
        fprintf(stderr, "FATAL JNI DISCIPLINE VIOLATION: %s called while exception '%s' is pending!\n",
                fn_name, g_jni.exception_class);
        abort();
    }
}

static MockObj *mock_alloc_obj(MockObjKind kind) {
    MockObj *o = (MockObj *)calloc(1, sizeof(MockObj));
    assert(o != NULL);
    o->kind = kind;
    o->next = g_jni.allocated_objs;
    g_jni.allocated_objs = o;
    return o;
}

static jbyteArray mock_make_byte_array(jsize len, uint8_t fill) {
    MockObj *o = mock_alloc_obj(OBJ_BYTE_ARRAY);
    o->len = len;
    if (len > 0) {
        o->bytes = (jbyte *)malloc((size_t)len);
        assert(o->bytes != NULL);
        memset(o->bytes, fill, (size_t)len);
    } else {
        /* Valid non-NULL 1-byte backing so empty arrays yield non-NULL ptr */
        o->bytes = (jbyte *)malloc(1);
        assert(o->bytes != NULL);
        o->bytes[0] = 0;
    }
    return (jbyteArray)o;
}

static jboolean JNICALL mock_ExceptionCheck(JNIEnv *env) {
    (void)env;
    return g_jni.exception_pending ? JNI_TRUE : JNI_FALSE;
}

static jclass JNICALL mock_FindClass(JNIEnv *env, const char *name) {
    (void)env;
    mock_jni_assert_no_pending_exception("FindClass");
    assert(name != NULL);
    g_jni.find_class_calls++;
    if (g_jni.fail_find_class_on > 0 && g_jni.find_class_calls == g_jni.fail_find_class_on) {
        g_jni.exception_pending = true;
        snprintf(g_jni.exception_class, sizeof(g_jni.exception_class), "java/lang/NoClassDefFoundError");
        snprintf(g_jni.exception_msg, sizeof(g_jni.exception_msg), "Injected FindClass failure");
        return NULL;
    }
    MockObj *cls = mock_alloc_obj(OBJ_CLASS);
    snprintf(cls->name, sizeof(cls->name), "%s", name);
    return (jclass)cls;
}

static jint JNICALL mock_ThrowNew(JNIEnv *env, jclass clazz, const char *msg) {
    (void)env;
    mock_jni_assert_no_pending_exception("ThrowNew");
    assert(clazz != NULL);
    MockObj *cls = (MockObj *)clazz;
    assert(cls->kind == OBJ_CLASS);
    g_jni.exception_pending = true;
    snprintf(g_jni.exception_class, sizeof(g_jni.exception_class), "%s", cls->name);
    snprintf(g_jni.exception_msg, sizeof(g_jni.exception_msg), "%s", msg ? msg : "");
    return 0;
}

static void JNICALL mock_DeleteLocalRef(JNIEnv *env, jobject obj) {
    (void)env;
    /* DeleteLocalRef IS allowed with a pending exception per JNI spec. */
    if (obj != NULL) {
        MockObj *o = (MockObj *)obj;
        assert(!o->ref_deleted && "Double DeleteLocalRef detected");
        o->ref_deleted = 1;
    }
}

static jsize JNICALL mock_GetArrayLength(JNIEnv *env, jarray array) {
    (void)env;
    mock_jni_assert_no_pending_exception("GetArrayLength");
    assert(array != NULL && "NULL array passed to GetArrayLength");
    g_jni.get_len_calls++;
    if (g_jni.fail_get_len_on > 0 && g_jni.get_len_calls == g_jni.fail_get_len_on) {
        g_jni.exception_pending = true;
        snprintf(g_jni.exception_class, sizeof(g_jni.exception_class), "java/lang/RuntimeException");
        return 0;
    }
    MockObj *o = (MockObj *)array;
    return o->len;
}

static jbyte *JNICALL mock_GetByteArrayElements(JNIEnv *env, jbyteArray array, jboolean *isCopy) {
    (void)env;
    mock_jni_assert_no_pending_exception("GetByteArrayElements");
    assert(array != NULL && "NULL array passed to GetByteArrayElements");
    g_jni.get_elems_calls++;
    if (g_jni.fail_get_elems_on > 0 && g_jni.get_elems_calls == g_jni.fail_get_elems_on) {
        g_jni.exception_pending = true;
        snprintf(g_jni.exception_class, sizeof(g_jni.exception_class), "java/lang/OutOfMemoryError");
        snprintf(g_jni.exception_msg, sizeof(g_jni.exception_msg), "Injected GetByteArrayElements failure");
        return NULL;
    }
    MockObj *o = (MockObj *)array;
    assert(o->kind == OBJ_BYTE_ARRAY);
    size_t sz = o->len > 0 ? (size_t)o->len : 1;
    jbyte *copy = (jbyte *)malloc(sz);
    assert(copy != NULL);
    memcpy(copy, o->bytes, sz);
    if (isCopy != NULL) {
        *isCopy = JNI_TRUE;
    }
    return copy;
}

static void JNICALL mock_ReleaseByteArrayElements(JNIEnv *env, jbyteArray array, jbyte *elems, jint mode) {
    (void)env;
    /* ReleaseByteArrayElements IS allowed with a pending exception per JNI spec. */
    assert(array != NULL);
    assert(elems != NULL);
    assert(mode == JNI_ABORT && "Expected JNI_ABORT when releasing read-only JNI byte arrays");
    g_jni.release_elems_calls++;
    free(elems);
}

static jobjectArray JNICALL mock_NewObjectArray(JNIEnv *env, jsize len, jclass clazz, jobject init) {
    (void)env;
    (void)init;
    mock_jni_assert_no_pending_exception("NewObjectArray");
    assert(clazz != NULL && "NULL class passed to NewObjectArray");
    assert(len >= 0);
    g_jni.new_obj_array_calls++;
    if (g_jni.fail_new_obj_array_on > 0 && g_jni.new_obj_array_calls == g_jni.fail_new_obj_array_on) {
        g_jni.exception_pending = true;
        snprintf(g_jni.exception_class, sizeof(g_jni.exception_class), "java/lang/OutOfMemoryError");
        snprintf(g_jni.exception_msg, sizeof(g_jni.exception_msg), "Injected NewObjectArray failure");
        return NULL;
    }
    MockObj *o = mock_alloc_obj(OBJ_OBJECT_ARRAY);
    o->len = len;
    o->elems = (MockObj **)calloc((size_t)len, sizeof(MockObj *));
    assert(o->elems != NULL);
    return (jobjectArray)o;
}

static jbyteArray JNICALL mock_NewByteArray(JNIEnv *env, jsize len) {
    (void)env;
    mock_jni_assert_no_pending_exception("NewByteArray");
    assert(len >= 0);
    g_jni.new_byte_array_calls++;
    if (g_jni.fail_new_byte_array_on > 0 && g_jni.new_byte_array_calls == g_jni.fail_new_byte_array_on) {
        g_jni.exception_pending = true;
        snprintf(g_jni.exception_class, sizeof(g_jni.exception_class), "java/lang/OutOfMemoryError");
        snprintf(g_jni.exception_msg, sizeof(g_jni.exception_msg), "Injected NewByteArray failure");
        return NULL;
    }
    return mock_make_byte_array(len, 0);
}

static void JNICALL mock_SetByteArrayRegion(JNIEnv *env, jbyteArray array, jsize start, jsize len, const jbyte *buf) {
    (void)env;
    mock_jni_assert_no_pending_exception("SetByteArrayRegion");
    assert(array != NULL && "NULL array passed to SetByteArrayRegion");
    assert(buf != NULL && "NULL buf passed to SetByteArrayRegion");
    g_jni.set_byte_region_calls++;
    if (g_jni.fail_set_byte_region_on > 0 && g_jni.set_byte_region_calls == g_jni.fail_set_byte_region_on) {
        g_jni.exception_pending = true;
        snprintf(g_jni.exception_class, sizeof(g_jni.exception_class), "java/lang/ArrayIndexOutOfBoundsException");
        snprintf(g_jni.exception_msg, sizeof(g_jni.exception_msg), "Injected SetByteArrayRegion failure");
        return;
    }
    MockObj *o = (MockObj *)array;
    assert(o->kind == OBJ_BYTE_ARRAY);
    assert(start >= 0 && len >= 0 && start + len <= o->len);
    if (len > 0) {
        memcpy(o->bytes + start, buf, (size_t)len);
    }
}

static void JNICALL mock_SetObjectArrayElement(JNIEnv *env, jobjectArray array, jsize index, jobject val) {
    (void)env;
    mock_jni_assert_no_pending_exception("SetObjectArrayElement");
    assert(array != NULL && "NULL array passed to SetObjectArrayElement");
    assert(val != NULL && "NULL element passed to SetObjectArrayElement");
    g_jni.set_obj_elem_calls++;
    if (g_jni.fail_set_obj_elem_on > 0 && g_jni.set_obj_elem_calls == g_jni.fail_set_obj_elem_on) {
        g_jni.exception_pending = true;
        snprintf(g_jni.exception_class, sizeof(g_jni.exception_class), "java/lang/ArrayStoreException");
        snprintf(g_jni.exception_msg, sizeof(g_jni.exception_msg), "Injected SetObjectArrayElement failure");
        return;
    }
    MockObj *o = (MockObj *)array;
    assert(o->kind == OBJ_OBJECT_ARRAY);
    assert(index >= 0 && index < o->len);
    o->elems[index] = (MockObj *)val;
}

static TestJniNativeInterface g_jni_table;
static JNIEnv g_jni_env_val;
static JNIEnv *g_env = &g_jni_env_val;

static void init_mock_jni_table(void) {
    memset(&g_jni_table, 0, sizeof(g_jni_table));
    g_jni_table.ExceptionCheck = mock_ExceptionCheck;
    g_jni_table.FindClass = mock_FindClass;
    g_jni_table.ThrowNew = mock_ThrowNew;
    g_jni_table.DeleteLocalRef = mock_DeleteLocalRef;
    g_jni_table.GetArrayLength = mock_GetArrayLength;
    g_jni_table.GetByteArrayElements = mock_GetByteArrayElements;
    g_jni_table.ReleaseByteArrayElements = mock_ReleaseByteArrayElements;
    g_jni_table.NewObjectArray = mock_NewObjectArray;
    g_jni_table.NewByteArray = mock_NewByteArray;
    g_jni_table.SetByteArrayRegion = mock_SetByteArrayRegion;
    g_jni_table.SetObjectArrayElement = mock_SetObjectArrayElement;
    g_jni_env_val = &g_jni_table;
}

static void reset_state(void) {
    MockObj *cur = g_jni.allocated_objs;
    while (cur != NULL) {
        MockObj *next = cur->next;
        free(cur->bytes);
        free(cur->elems);
        free(cur);
        cur = next;
    }
    memset(&g_jni, 0, sizeof(g_jni));

    g_alloc_calls = 0;
    g_fail_alloc_on = 0;
    g_active_allocs = 0;

    g_sig_new_calls = 0;
    g_sig_free_calls = 0;
    g_sig_keypair_calls = 0;
    g_sig_sign_calls = 0;
    g_sig_verify_calls = 0;

    g_kem_new_calls = 0;
    g_kem_free_calls = 0;
    g_kem_keypair_calls = 0;
    g_kem_encaps_calls = 0;
    g_kem_decaps_calls = 0;

    g_cleanse_calls = 0;
    g_cleanse_bytes = 0;

    g_fail_sig_new = false;
    g_fail_sig_keypair = false;
    g_fail_sig_sign = false;
    g_fail_sig_verify = false;

    g_fail_kem_new = false;
    g_fail_kem_keypair = false;
    g_fail_kem_encaps = false;
    g_fail_kem_decaps = false;
}

static void assert_no_leaks(void) {
    assert(g_sig_new_calls == g_sig_free_calls && "OQS_SIG leak detected");
    assert(g_kem_new_calls == g_kem_free_calls && "OQS_KEM leak detected");
    assert(g_active_allocs == 0 && "Native heap allocation leak detected");
    int successful_gets = g_jni.get_elems_calls;
    if (g_jni.fail_get_elems_on > 0 && g_jni.get_elems_calls >= g_jni.fail_get_elems_on) {
        successful_gets--;
    }
    assert(successful_gets == g_jni.release_elems_calls && "Unbalanced JNI Get/ReleaseByteArrayElements");
}

/* ── Include Production Bridges with Tracked Allocators ─────────────────── */

#define malloc(sz) test_malloc(sz)
#define calloc(n, sz) test_calloc((n), (sz))
#define free(p) test_free(p)

#include "../../android/app/src/main/cpp/oqs_jni.c"
#include "../../ios/Runner/OqsBridge.c"

#undef malloc
#undef calloc
#undef free

/* ── Function Pointer Descriptors for Parameterized Testing ─────────────── */

typedef jbyteArray (JNICALL *JniSigSignFn)(JNIEnv *, jclass, jbyteArray, jbyteArray);
typedef jboolean (JNICALL *JniSigVerifyFn)(JNIEnv *, jclass, jbyteArray, jbyteArray, jbyteArray);
typedef jobjectArray (JNICALL *JniSigKeygenFn)(JNIEnv *, jclass);

typedef jobjectArray (JNICALL *JniKemEncapsFn)(JNIEnv *, jclass, jbyteArray);
typedef jbyteArray (JNICALL *JniKemDecapsFn)(JNIEnv *, jclass, jbyteArray, jbyteArray);
typedef jobjectArray (JNICALL *JniKemKeygenFn)(JNIEnv *, jclass);

typedef OqsKeyPair *(*IosKeygenFn)(void);
typedef OqsBuffer *(*IosSigSignFn)(const uint8_t *, size_t, const uint8_t *, size_t);
typedef int (*IosSigVerifyFn)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t);
typedef OqsEncapsResult *(*IosKemEncapsFn)(const uint8_t *, size_t);
typedef OqsBuffer *(*IosKemDecapsFn)(const uint8_t *, size_t, const uint8_t *, size_t);

typedef struct {
    const char *name;
    size_t pk_len;
    size_t sk_len;
    size_t sig_len;
    JniSigSignFn jni_sign;
    JniSigVerifyFn jni_verify;
    JniSigKeygenFn jni_keygen;
    IosKeygenFn ios_keygen;
    IosSigSignFn ios_sign;
    IosSigVerifyFn ios_verify;
} SigAlgSpec;

typedef struct {
    const char *name;
    size_t pk_len;
    size_t sk_len;
    size_t ct_len;
    size_t ss_len;
    JniKemEncapsFn jni_encaps;
    JniKemDecapsFn jni_decaps;
    JniKemKeygenFn jni_keygen;
    IosKeygenFn ios_keygen;
    IosKemEncapsFn ios_encaps;
    IosKemDecapsFn ios_decaps;
} KemAlgSpec;

static const SigAlgSpec kSigSpecs[] = {
    {
        "ML-DSA-65",
        OQS_SIG_ml_dsa_65_length_public_key,
        OQS_SIG_ml_dsa_65_length_secret_key,
        OQS_SIG_ml_dsa_65_length_signature,
        JNI_FN(nativeMlDsa65Sign),
        JNI_FN(nativeMlDsa65Verify),
        JNI_FN(nativeMlDsa65Keygen),
        oqs_ml_dsa65_keygen,
        oqs_ml_dsa65_sign,
        oqs_ml_dsa65_verify,
    },
    {
        "ML-DSA-87",
        OQS_SIG_ml_dsa_87_length_public_key,
        OQS_SIG_ml_dsa_87_length_secret_key,
        OQS_SIG_ml_dsa_87_length_signature,
        JNI_FN(nativeMlDsa87Sign),
        JNI_FN(nativeMlDsa87Verify),
        JNI_FN(nativeMlDsa87Keygen),
        oqs_ml_dsa87_keygen,
        oqs_ml_dsa87_sign,
        oqs_ml_dsa87_verify,
    },
    {
        "SLH-DSA-SHA2-128f",
        OQS_SIG_slh_dsa_pure_sha2_128f_length_public_key,
        OQS_SIG_slh_dsa_pure_sha2_128f_length_secret_key,
        OQS_SIG_slh_dsa_pure_sha2_128f_length_signature,
        JNI_FN(nativeSlhDsaSha2128fSign),
        JNI_FN(nativeSlhDsaSha2128fVerify),
        JNI_FN(nativeSlhDsaSha2128fKeygen),
        oqs_slh_dsa_sha2_128f_keygen,
        oqs_slh_dsa_sha2_128f_sign,
        oqs_slh_dsa_sha2_128f_verify,
    },
};

static const KemAlgSpec kKemSpecs[] = {
    {
        "ML-KEM-768",
        OQS_KEM_ml_kem_768_length_public_key,
        OQS_KEM_ml_kem_768_length_secret_key,
        OQS_KEM_ml_kem_768_length_ciphertext,
        OQS_KEM_ml_kem_768_length_shared_secret,
        JNI_FN(nativeMlKem768Encaps),
        JNI_FN(nativeMlKem768Decaps),
        JNI_FN(nativeMlKem768Keygen),
        oqs_ml_kem768_keygen,
        oqs_ml_kem768_encaps,
        oqs_ml_kem768_decaps,
    },
    {
        "ML-KEM-1024",
        OQS_KEM_ml_kem_1024_length_public_key,
        OQS_KEM_ml_kem_1024_length_secret_key,
        OQS_KEM_ml_kem_1024_length_ciphertext,
        OQS_KEM_ml_kem_1024_length_shared_secret,
        JNI_FN(nativeMlKem1024Encaps),
        JNI_FN(nativeMlKem1024Decaps),
        JNI_FN(nativeMlKem1024Keygen),
        oqs_ml_kem1024_keygen,
        oqs_ml_kem1024_encaps,
        oqs_ml_kem1024_decaps,
    },
};

/* ── Test Counter ───────────────────────────────────────────────────────── */

static int g_tests_passed = 0;

/* ── 1. Android JNI Signature Tests (ML-DSA-65, ML-DSA-87, SLH-DSA-128f) ── */

static void run_jni_sig_sign_suite(const SigAlgSpec *spec) {
    const jsize exact = (jsize)spec->sk_len;
    const jsize bad_lengths[] = {0, 1, exact - 1, exact + 1, exact + 1024};

    for (size_t i = 0; i < sizeof(bad_lengths) / sizeof(bad_lengths[0]); i++) {
        reset_state();
        jbyteArray msg = mock_make_byte_array(32, 0x11);
        jbyteArray sk = mock_make_byte_array(bad_lengths[i], 0x22);
        jbyteArray sig = spec->jni_sign(g_env, NULL, msg, sk);

        assert(sig == NULL);
        assert(g_jni.exception_pending);
        assert(strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
        assert(g_jni.get_elems_calls == 0);
        assert(g_sig_sign_calls == 0);
        assert_no_leaks();
    }

    /* Exact length succeeds (non-empty and empty message) */
    reset_state();
    jbyteArray sig = spec->jni_sign(g_env, NULL, mock_make_byte_array(64, 0x11), mock_make_byte_array(exact, 0x22));
    assert(sig != NULL && !g_jni.exception_pending);
    assert(((MockObj *)sig)->len == (jsize)spec->sig_len);
    assert(g_sig_sign_calls == 1 && g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    sig = spec->jni_sign(g_env, NULL, mock_make_byte_array(0, 0x00), mock_make_byte_array(exact, 0x22));
    assert(sig != NULL && !g_jni.exception_pending && g_sig_sign_calls == 1);
    assert_no_leaks();

    /* NULL arguments & NULL env rejected */
    reset_state();
    assert(spec->jni_sign(NULL, NULL, mock_make_byte_array(16, 0), mock_make_byte_array(exact, 0)) == NULL);
    assert(g_sig_sign_calls == 0);
    assert_no_leaks();

    reset_state();
    assert(spec->jni_sign(g_env, NULL, NULL, mock_make_byte_array(exact, 0)) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
    assert(g_sig_sign_calls == 0);
    assert_no_leaks();

    reset_state();
    assert(spec->jni_sign(g_env, NULL, mock_make_byte_array(16, 0), NULL) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
    assert(g_sig_sign_calls == 0);
    assert_no_leaks();

    /* Fault injection: OQS_SIG_new, GetArrayLength #1/#2, GetByteArrayElements #1/#2, malloc, OQS_SIG_sign, NewByteArray, SetByteArrayRegion */
    reset_state();
    g_fail_sig_new = true;
    assert(spec->jni_sign(g_env, NULL, mock_make_byte_array(16, 1), mock_make_byte_array(exact, 2)) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/RuntimeException") == 0);
    assert(g_sig_sign_calls == 0);
    assert_no_leaks();

    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_jni.fail_get_len_on = k;
        assert(spec->jni_sign(g_env, NULL, mock_make_byte_array(16, 1), mock_make_byte_array(exact, 2)) == NULL);
        assert(g_jni.exception_pending && g_sig_sign_calls == 0);
        assert_no_leaks();

        reset_state();
        g_jni.fail_get_elems_on = k;
        assert(spec->jni_sign(g_env, NULL, mock_make_byte_array(16, 1), mock_make_byte_array(exact, 2)) == NULL);
        assert(g_jni.exception_pending && g_sig_sign_calls == 0);
        assert_no_leaks();
    }

    reset_state();
    g_fail_alloc_on = 1;
    assert(spec->jni_sign(g_env, NULL, mock_make_byte_array(16, 1), mock_make_byte_array(exact, 2)) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/OutOfMemoryError") == 0);
    assert(g_sig_sign_calls == 0);
    assert_no_leaks();

    reset_state();
    g_fail_sig_sign = true;
    assert(spec->jni_sign(g_env, NULL, mock_make_byte_array(16, 1), mock_make_byte_array(exact, 2)) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/RuntimeException") == 0);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    g_jni.fail_new_byte_array_on = 1;
    assert(spec->jni_sign(g_env, NULL, mock_make_byte_array(16, 1), mock_make_byte_array(exact, 2)) == NULL);
    assert(g_jni.exception_pending && g_jni.set_byte_region_calls == 0 && g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    g_jni.fail_set_byte_region_on = 1;
    assert(spec->jni_sign(g_env, NULL, mock_make_byte_array(16, 1), mock_make_byte_array(exact, 2)) == NULL);
    assert(g_jni.exception_pending && g_cleanse_calls >= 1);
    assert_no_leaks();

    g_tests_passed++;
    printf("  [PASS] jni_sig_sign[%s]\n", spec->name);
}

static void run_jni_sig_verify_suite(const SigAlgSpec *spec) {
    const jsize exact_pk = (jsize)spec->pk_len;
    const jsize exact_sig = (jsize)spec->sig_len;
    const jsize bad_pk_lens[] = {0, 1, exact_pk - 1, exact_pk + 1, exact_pk + 512};

    for (size_t i = 0; i < sizeof(bad_pk_lens) / sizeof(bad_pk_lens[0]); i++) {
        reset_state();
        jboolean ok = spec->jni_verify(
            g_env, NULL,
            mock_make_byte_array(32, 1),
            mock_make_byte_array(exact_sig, 2),
            mock_make_byte_array(bad_pk_lens[i], 3)
        );
        assert(ok == JNI_FALSE);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
        assert(g_jni.get_elems_calls == 0 && g_sig_verify_calls == 0);
        assert_no_leaks();
    }

    /* Short (0, 1, exact-1) and oversized (exact+1, exact+100) signatures rejected before liboqs */
    const jsize bad_sig_lens[] = {0, 1, exact_sig - 1, exact_sig + 1, exact_sig + 100};
    for (size_t i = 0; i < sizeof(bad_sig_lens) / sizeof(bad_sig_lens[0]); i++) {
        reset_state();
        jboolean ok = spec->jni_verify(
            g_env, NULL,
            mock_make_byte_array(32, 1),
            mock_make_byte_array(bad_sig_lens[i], 2),
            mock_make_byte_array(exact_pk, 3)
        );
        assert(ok == JNI_FALSE);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
        assert(g_jni.get_elems_calls == 0 && g_sig_verify_calls == 0);
        assert_no_leaks();
    }

    /* NULL env & NULL args rejected */
    reset_state();
    assert(spec->jni_verify(NULL, NULL, mock_make_byte_array(32, 1), mock_make_byte_array(exact_sig, 2), mock_make_byte_array(exact_pk, 3)) == JNI_FALSE);
    assert(g_sig_verify_calls == 0);
    assert_no_leaks();

    reset_state();
    assert(spec->jni_verify(g_env, NULL, NULL, mock_make_byte_array(exact_sig, 2), mock_make_byte_array(exact_pk, 3)) == JNI_FALSE);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
    assert_no_leaks();

    reset_state();
    assert(spec->jni_verify(g_env, NULL, mock_make_byte_array(32, 1), NULL, mock_make_byte_array(exact_pk, 3)) == JNI_FALSE);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
    assert_no_leaks();

    reset_state();
    assert(spec->jni_verify(g_env, NULL, mock_make_byte_array(32, 1), mock_make_byte_array(exact_sig, 2), NULL) == JNI_FALSE);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
    assert_no_leaks();

    /* Exact pk + exact sig succeeds */
    reset_state();
    jboolean ok = spec->jni_verify(
        g_env, NULL,
        mock_make_byte_array(32, 1),
        mock_make_byte_array(exact_sig, 2),
        mock_make_byte_array(exact_pk, 3)
    );
    assert(ok == JNI_TRUE && !g_jni.exception_pending && g_sig_verify_calls == 1);
    assert_no_leaks();

    /* Fault injection: OQS_SIG_new, GetArrayLength #1..#3, GetByteArrayElements #1..#3 */
    reset_state();
    g_fail_sig_new = true;
    assert(spec->jni_verify(g_env, NULL, mock_make_byte_array(32, 1), mock_make_byte_array(exact_sig, 2), mock_make_byte_array(exact_pk, 3)) == JNI_FALSE);
    assert(g_jni.exception_pending && g_sig_verify_calls == 0);
    assert_no_leaks();

    for (int k = 1; k <= 3; k++) {
        reset_state();
        g_jni.fail_get_len_on = k;
        assert(spec->jni_verify(g_env, NULL, mock_make_byte_array(32, 1), mock_make_byte_array(exact_sig, 2), mock_make_byte_array(exact_pk, 3)) == JNI_FALSE);
        assert(g_jni.exception_pending && g_sig_verify_calls == 0);
        assert_no_leaks();

        reset_state();
        g_jni.fail_get_elems_on = k;
        assert(spec->jni_verify(g_env, NULL, mock_make_byte_array(32, 1), mock_make_byte_array(exact_sig, 2), mock_make_byte_array(exact_pk, 3)) == JNI_FALSE);
        assert(g_jni.exception_pending && g_sig_verify_calls == 0);
        assert_no_leaks();
    }

    g_tests_passed++;
    printf("  [PASS] jni_sig_verify[%s]\n", spec->name);
}

static void run_jni_sig_keygen_suite(const SigAlgSpec *spec) {
    /* Happy path */
    reset_state();
    jobjectArray res = spec->jni_keygen(g_env, NULL);
    assert(res != NULL && !g_jni.exception_pending);
    MockObj *arr = (MockObj *)res;
    assert(arr->len == 2);
    assert(arr->elems[0]->len == (jsize)spec->pk_len);
    assert(arr->elems[1]->len == (jsize)spec->sk_len);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    /* NULL env */
    reset_state();
    assert(spec->jni_keygen(NULL, NULL) == NULL);
    assert_no_leaks();

    /* OQS_SIG_new failure */
    reset_state();
    g_fail_sig_new = true;
    assert(spec->jni_keygen(g_env, NULL) == NULL);
    assert(g_jni.exception_pending && g_sig_keypair_calls == 0);
    assert_no_leaks();

    /* malloc OOM on pk (#1) and sk (#2) */
    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(spec->jni_keygen(g_env, NULL) == NULL);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/OutOfMemoryError") == 0);
        assert(g_sig_keypair_calls == 0);
        assert_no_leaks();
    }

    /* OQS_SIG_keypair failure cleanses sk */
    reset_state();
    g_fail_sig_keypair = true;
    assert(spec->jni_keygen(g_env, NULL) == NULL);
    assert(g_jni.exception_pending && g_cleanse_calls >= 1);
    assert_no_leaks();

    /* JNI faults across FindClass, NewObjectArray, NewByteArray #1/#2, SetByteArrayRegion #1/#2, SetObjectArrayElement #1/#2 */
    reset_state();
    g_jni.fail_find_class_on = 1;
    assert(spec->jni_keygen(g_env, NULL) == NULL);
    assert(g_jni.exception_pending && g_jni.new_obj_array_calls == 0 && g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    g_jni.fail_new_obj_array_on = 1;
    assert(spec->jni_keygen(g_env, NULL) == NULL);
    assert(g_jni.exception_pending && g_jni.new_byte_array_calls == 0 && g_cleanse_calls >= 1);
    assert_no_leaks();

    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_jni.fail_new_byte_array_on = k;
        assert(spec->jni_keygen(g_env, NULL) == NULL);
        assert(g_jni.exception_pending && g_cleanse_calls >= 1);
        assert_no_leaks();

        reset_state();
        g_jni.fail_set_byte_region_on = k;
        assert(spec->jni_keygen(g_env, NULL) == NULL);
        assert(g_jni.exception_pending && g_cleanse_calls >= 1);
        assert_no_leaks();

        reset_state();
        g_jni.fail_set_obj_elem_on = k;
        assert(spec->jni_keygen(g_env, NULL) == NULL);
        assert(g_jni.exception_pending && g_cleanse_calls >= 1);
        assert_no_leaks();
    }

    g_tests_passed++;
    printf("  [PASS] jni_sig_keygen[%s]\n", spec->name);
}

/* ── 2. Android JNI KEM Tests (ML-KEM-768, ML-KEM-1024) ─────────────────── */

static void run_jni_kem_encaps_suite(const KemAlgSpec *spec) {
    const jsize exact_pk = (jsize)spec->pk_len;
    const jsize bad_lens[] = {0, 1, exact_pk - 1, exact_pk + 1, exact_pk + 512};

    for (size_t i = 0; i < sizeof(bad_lens) / sizeof(bad_lens[0]); i++) {
        reset_state();
        jobjectArray res = spec->jni_encaps(g_env, NULL, mock_make_byte_array(bad_lens[i], 0x33));
        assert(res == NULL);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
        assert(g_jni.get_elems_calls == 0 && g_kem_encaps_calls == 0);
        assert_no_leaks();
    }

    /* NULL env / NULL pk */
    reset_state();
    assert(spec->jni_encaps(NULL, NULL, mock_make_byte_array(exact_pk, 0x33)) == NULL);
    assert_no_leaks();

    reset_state();
    assert(spec->jni_encaps(g_env, NULL, NULL) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
    assert_no_leaks();

    /* Exact public key succeeds */
    reset_state();
    jobjectArray res = spec->jni_encaps(g_env, NULL, mock_make_byte_array(exact_pk, 0x33));
    assert(res != NULL && !g_jni.exception_pending);
    MockObj *arr = (MockObj *)res;
    assert(arr->len == 2);
    assert(arr->elems[0]->len == (jsize)spec->ct_len);
    assert(arr->elems[1]->len == (jsize)spec->ss_len);
    assert(g_kem_encaps_calls == 1 && g_cleanse_calls >= 1);
    assert_no_leaks();

    /* OQS_KEM_new & OOM on ct (#1) and ss (#2) & OQS_KEM_encaps failure */
    reset_state();
    g_fail_kem_new = true;
    assert(spec->jni_encaps(g_env, NULL, mock_make_byte_array(exact_pk, 0x33)) == NULL);
    assert(g_jni.exception_pending && g_kem_encaps_calls == 0);
    assert_no_leaks();

    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(spec->jni_encaps(g_env, NULL, mock_make_byte_array(exact_pk, 0x33)) == NULL);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/OutOfMemoryError") == 0);
        assert(g_kem_encaps_calls == 0);
        assert_no_leaks();
    }

    reset_state();
    g_fail_kem_encaps = true;
    assert(spec->jni_encaps(g_env, NULL, mock_make_byte_array(exact_pk, 0x33)) == NULL);
    assert(g_jni.exception_pending && g_cleanse_calls >= 1);
    assert_no_leaks();

    /* JNI faults */
    reset_state();
    g_jni.fail_get_elems_on = 1;
    assert(spec->jni_encaps(g_env, NULL, mock_make_byte_array(exact_pk, 0x33)) == NULL);
    assert(g_jni.exception_pending && g_kem_encaps_calls == 0);
    assert_no_leaks();

    reset_state();
    g_jni.fail_find_class_on = 1;
    assert(spec->jni_encaps(g_env, NULL, mock_make_byte_array(exact_pk, 0x33)) == NULL);
    assert(g_jni.exception_pending && g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    g_jni.fail_set_obj_elem_on = 2;
    assert(spec->jni_encaps(g_env, NULL, mock_make_byte_array(exact_pk, 0x33)) == NULL);
    assert(g_jni.exception_pending && g_cleanse_calls >= 1);
    assert_no_leaks();

    g_tests_passed++;
    printf("  [PASS] jni_kem_encaps[%s]\n", spec->name);
}

static void run_jni_kem_decaps_suite(const KemAlgSpec *spec) {
    const jsize exact_ct = (jsize)spec->ct_len;
    const jsize exact_sk = (jsize)spec->sk_len;

    const jsize bad_ct[] = {0, 1, exact_ct - 1, exact_ct + 1, exact_ct + 256};
    for (size_t i = 0; i < sizeof(bad_ct) / sizeof(bad_ct[0]); i++) {
        reset_state();
        jbyteArray ss = spec->jni_decaps(
            g_env, NULL,
            mock_make_byte_array(bad_ct[i], 0x44),
            mock_make_byte_array(exact_sk, 0x55)
        );
        assert(ss == NULL);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
        assert(g_jni.get_elems_calls == 0 && g_kem_decaps_calls == 0);
        assert_no_leaks();
    }

    const jsize bad_sk[] = {0, 1, exact_sk - 1, exact_sk + 1, exact_sk + 256};
    for (size_t i = 0; i < sizeof(bad_sk) / sizeof(bad_sk[0]); i++) {
        reset_state();
        jbyteArray ss = spec->jni_decaps(
            g_env, NULL,
            mock_make_byte_array(exact_ct, 0x44),
            mock_make_byte_array(bad_sk[i], 0x55)
        );
        assert(ss == NULL);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
        assert(g_jni.get_elems_calls == 0 && g_kem_decaps_calls == 0);
        assert_no_leaks();
    }

    /* NULL env / NULL args */
    reset_state();
    assert(spec->jni_decaps(NULL, NULL, mock_make_byte_array(exact_ct, 1), mock_make_byte_array(exact_sk, 2)) == NULL);
    assert_no_leaks();

    reset_state();
    assert(spec->jni_decaps(g_env, NULL, NULL, mock_make_byte_array(exact_sk, 2)) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
    assert_no_leaks();

    reset_state();
    assert(spec->jni_decaps(g_env, NULL, mock_make_byte_array(exact_ct, 1), NULL) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
    assert_no_leaks();

    /* Exact lengths succeed */
    reset_state();
    jbyteArray ss = spec->jni_decaps(g_env, NULL, mock_make_byte_array(exact_ct, 0x44), mock_make_byte_array(exact_sk, 0x55));
    assert(ss != NULL && !g_jni.exception_pending);
    assert(((MockObj *)ss)->len == (jsize)spec->ss_len);
    assert(g_kem_decaps_calls == 1 && g_cleanse_calls >= 1);
    assert_no_leaks();

    /* OOM, OQS_KEM_new, OQS_KEM_decaps, and JNI faults */
    reset_state();
    g_fail_kem_new = true;
    assert(spec->jni_decaps(g_env, NULL, mock_make_byte_array(exact_ct, 1), mock_make_byte_array(exact_sk, 2)) == NULL);
    assert(g_jni.exception_pending && g_kem_decaps_calls == 0);
    assert_no_leaks();

    reset_state();
    g_fail_alloc_on = 1;
    assert(spec->jni_decaps(g_env, NULL, mock_make_byte_array(exact_ct, 1), mock_make_byte_array(exact_sk, 2)) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/OutOfMemoryError") == 0);
    assert(g_kem_decaps_calls == 0);
    assert_no_leaks();

    reset_state();
    g_fail_kem_decaps = true;
    assert(spec->jni_decaps(g_env, NULL, mock_make_byte_array(exact_ct, 1), mock_make_byte_array(exact_sk, 2)) == NULL);
    assert(g_jni.exception_pending && g_cleanse_calls >= 1);
    assert_no_leaks();

    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_jni.fail_get_elems_on = k;
        assert(spec->jni_decaps(g_env, NULL, mock_make_byte_array(exact_ct, 1), mock_make_byte_array(exact_sk, 2)) == NULL);
        assert(g_jni.exception_pending && g_kem_decaps_calls == 0);
        assert_no_leaks();
    }

    reset_state();
    g_jni.fail_new_byte_array_on = 1;
    assert(spec->jni_decaps(g_env, NULL, mock_make_byte_array(exact_ct, 1), mock_make_byte_array(exact_sk, 2)) == NULL);
    assert(g_jni.exception_pending && g_jni.set_byte_region_calls == 0 && g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    g_jni.fail_set_byte_region_on = 1;
    assert(spec->jni_decaps(g_env, NULL, mock_make_byte_array(exact_ct, 1), mock_make_byte_array(exact_sk, 2)) == NULL);
    assert(g_jni.exception_pending && g_cleanse_calls >= 1);
    assert_no_leaks();

    g_tests_passed++;
    printf("  [PASS] jni_kem_decaps[%s]\n", spec->name);
}

static void run_jni_kem_keygen_suite(const KemAlgSpec *spec) {
    reset_state();
    jobjectArray res = spec->jni_keygen(g_env, NULL);
    assert(res != NULL && !g_jni.exception_pending);
    MockObj *arr = (MockObj *)res;
    assert(arr->len == 2);
    assert(arr->elems[0]->len == (jsize)spec->pk_len);
    assert(arr->elems[1]->len == (jsize)spec->sk_len);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    assert(spec->jni_keygen(NULL, NULL) == NULL);
    assert_no_leaks();

    reset_state();
    g_fail_kem_new = true;
    assert(spec->jni_keygen(g_env, NULL) == NULL);
    assert(g_jni.exception_pending && g_kem_keypair_calls == 0);
    assert_no_leaks();

    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(spec->jni_keygen(g_env, NULL) == NULL);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/OutOfMemoryError") == 0);
        assert(g_kem_keypair_calls == 0);
        assert_no_leaks();
    }

    reset_state();
    g_fail_kem_keypair = true;
    assert(spec->jni_keygen(g_env, NULL) == NULL);
    assert(g_jni.exception_pending && g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    g_jni.fail_set_obj_elem_on = 1;
    assert(spec->jni_keygen(g_env, NULL) == NULL);
    assert(g_jni.exception_pending && g_cleanse_calls >= 1);
    assert_no_leaks();

    g_tests_passed++;
    printf("  [PASS] jni_kem_keygen[%s]\n", spec->name);
}

/* ── 3. iOS C Bridge Signature Tests (ML-DSA-65, ML-DSA-87, SLH-DSA-128f) ─ */

static void run_ios_sig_suite(const SigAlgSpec *spec) {
    const size_t exact_pk = spec->pk_len;
    const size_t exact_sk = spec->sk_len;
    const size_t exact_sig = spec->sig_len;
    uint8_t msg[32] = {0};
    uint8_t *pk = (uint8_t *)malloc(exact_pk + 64);
    uint8_t *sk = (uint8_t *)malloc(exact_sk + 64);
    uint8_t *sig = (uint8_t *)malloc(exact_sig + 64);
    assert(pk != NULL && sk != NULL && sig != NULL);
    memset(pk, 0x11, exact_pk + 64);
    memset(sk, 0x22, exact_sk + 64);
    memset(sig, 0x33, exact_sig + 64);

    /* Keygen success + OQS_SIG_new failure + OOM #1..#3 + keypair failure */
    reset_state();
    OqsKeyPair *kp = spec->ios_keygen();
    assert(kp != NULL);
    assert(kp->public_key_length == exact_pk);
    assert(kp->secret_key_length == exact_sk);
    oqs_free_keypair(kp);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    g_fail_sig_new = true;
    assert(spec->ios_keygen() == NULL);
    assert(g_alloc_calls == 0);
    assert_no_leaks();

    for (int k = 1; k <= 3; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(spec->ios_keygen() == NULL);
        assert(g_sig_keypair_calls == 0);
        assert_no_leaks();
    }

    reset_state();
    g_fail_sig_keypair = true;
    assert(spec->ios_keygen() == NULL);
    assert(g_cleanse_calls >= 1 && g_cleanse_bytes >= exact_sk);
    assert_no_leaks();

    /* Sign: bad secret key lengths rejected BEFORE allocation or liboqs */
    const size_t bad_sk[] = {0, 1, exact_sk - 1, exact_sk + 1, exact_sk + 64};
    for (size_t i = 0; i < sizeof(bad_sk) / sizeof(bad_sk[0]); i++) {
        reset_state();
        assert(spec->ios_sign(msg, sizeof(msg), sk, bad_sk[i]) == NULL);
        assert(g_sig_sign_calls == 0 && g_alloc_calls == 0);
        assert_no_leaks();
    }

    /* Sign: NULL inputs rejected */
    reset_state();
    assert(spec->ios_sign(NULL, sizeof(msg), sk, exact_sk) == NULL);
    assert(spec->ios_sign(msg, sizeof(msg), NULL, exact_sk) == NULL);
    assert(g_sig_sign_calls == 0 && g_alloc_calls == 0);
    assert_no_leaks();

    /* Sign: OOM #1/#2 & OQS_SIG_sign failure cleanses full buffer */
    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(spec->ios_sign(msg, sizeof(msg), sk, exact_sk) == NULL);
        assert(g_sig_sign_calls == 0);
        assert_no_leaks();
    }

    reset_state();
    g_fail_sig_sign = true;
    assert(spec->ios_sign(msg, sizeof(msg), sk, exact_sk) == NULL);
    assert(g_cleanse_calls >= 1 && g_cleanse_bytes >= exact_sig);
    assert_no_leaks();

    /* Sign: exact succeeds */
    reset_state();
    OqsBuffer *out = spec->ios_sign(msg, sizeof(msg), sk, exact_sk);
    assert(out != NULL && out->length == exact_sig && g_sig_sign_calls == 1);
    oqs_free_buffer(out);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    /* Verify: bad public keys & bad signatures (0, 1, exact-1, exact+1, exact+64) rejected before liboqs */
    const size_t bad_pk[] = {0, 1, exact_pk - 1, exact_pk + 1, exact_pk + 64};
    for (size_t i = 0; i < sizeof(bad_pk) / sizeof(bad_pk[0]); i++) {
        reset_state();
        assert(spec->ios_verify(msg, sizeof(msg), sig, exact_sig, pk, bad_pk[i]) == 0);
        assert(g_sig_verify_calls == 0);
        assert_no_leaks();
    }

    const size_t bad_sig[] = {0, 1, exact_sig - 1, exact_sig + 1, exact_sig + 64};
    for (size_t i = 0; i < sizeof(bad_sig) / sizeof(bad_sig[0]); i++) {
        reset_state();
        assert(spec->ios_verify(msg, sizeof(msg), sig, bad_sig[i], pk, exact_pk) == 0);
        assert(g_sig_verify_calls == 0);
        assert_no_leaks();
    }

    /* Verify: NULL pointers rejected before liboqs */
    reset_state();
    assert(spec->ios_verify(NULL, sizeof(msg), sig, exact_sig, pk, exact_pk) == 0);
    assert(spec->ios_verify(msg, sizeof(msg), NULL, exact_sig, pk, exact_pk) == 0);
    assert(spec->ios_verify(msg, sizeof(msg), sig, exact_sig, NULL, exact_pk) == 0);
    assert(g_sig_verify_calls == 0);
    assert_no_leaks();

    /* Verify: OQS_SIG_new failure */
    reset_state();
    g_fail_sig_new = true;
    assert(spec->ios_verify(msg, sizeof(msg), sig, exact_sig, pk, exact_pk) == 0);
    assert(g_sig_verify_calls == 0);
    assert_no_leaks();

    /* Verify: exact succeeds */
    reset_state();
    assert(spec->ios_verify(msg, sizeof(msg), sig, exact_sig, pk, exact_pk) == 1);
    assert(g_sig_verify_calls == 1);
    assert_no_leaks();

    free(pk);
    free(sk);
    free(sig);

    g_tests_passed++;
    printf("  [PASS] ios_sig_bridge[%s]\n", spec->name);
}

/* ── 4. iOS C Bridge KEM Tests (ML-KEM-768, ML-KEM-1024) ────────────────── */

static void run_ios_kem_suite(const KemAlgSpec *spec) {
    const size_t exact_pk = spec->pk_len;
    const size_t exact_sk = spec->sk_len;
    const size_t exact_ct = spec->ct_len;
    const size_t exact_ss = spec->ss_len;
    uint8_t *pk = (uint8_t *)malloc(exact_pk + 64);
    uint8_t *ct = (uint8_t *)malloc(exact_ct + 64);
    uint8_t *sk = (uint8_t *)malloc(exact_sk + 64);
    assert(pk != NULL && ct != NULL && sk != NULL);
    memset(pk, 0x33, exact_pk + 64);
    memset(ct, 0x44, exact_ct + 64);
    memset(sk, 0x55, exact_sk + 64);

    /* Keygen success + OQS_KEM_new failure + OOM #1..#3 + keypair failure */
    reset_state();
    OqsKeyPair *kp = spec->ios_keygen();
    assert(kp != NULL);
    assert(kp->public_key_length == exact_pk && kp->secret_key_length == exact_sk);
    oqs_free_keypair(kp);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    g_fail_kem_new = true;
    assert(spec->ios_keygen() == NULL);
    assert(g_alloc_calls == 0);
    assert_no_leaks();

    for (int k = 1; k <= 3; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(spec->ios_keygen() == NULL);
        assert(g_kem_keypair_calls == 0);
        assert_no_leaks();
    }

    reset_state();
    g_fail_kem_keypair = true;
    assert(spec->ios_keygen() == NULL);
    assert(g_cleanse_calls >= 1 && g_cleanse_bytes >= exact_sk);
    assert_no_leaks();

    /* Encaps: bad pk lengths rejected BEFORE allocation or liboqs */
    const size_t bad_pk[] = {0, 1, exact_pk - 1, exact_pk + 1, exact_pk + 64};
    for (size_t i = 0; i < sizeof(bad_pk) / sizeof(bad_pk[0]); i++) {
        reset_state();
        assert(spec->ios_encaps(pk, bad_pk[i]) == NULL);
        assert(g_kem_encaps_calls == 0 && g_alloc_calls == 0);
        assert_no_leaks();
    }

    reset_state();
    assert(spec->ios_encaps(NULL, exact_pk) == NULL);
    assert(g_kem_encaps_calls == 0 && g_alloc_calls == 0);
    assert_no_leaks();

    for (int k = 1; k <= 3; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(spec->ios_encaps(pk, exact_pk) == NULL);
        assert(g_kem_encaps_calls == 0);
        assert_no_leaks();
    }

    reset_state();
    g_fail_kem_encaps = true;
    assert(spec->ios_encaps(pk, exact_pk) == NULL);
    assert(g_cleanse_calls >= 1 && g_cleanse_bytes >= exact_ss);
    assert_no_leaks();

    reset_state();
    OqsEncapsResult *er = spec->ios_encaps(pk, exact_pk);
    assert(er != NULL && er->ciphertext_length == exact_ct && er->shared_secret_length == exact_ss);
    assert(g_kem_encaps_calls == 1);
    oqs_free_encaps(er);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    /* Decaps: bad ct and bad sk rejected BEFORE allocation or liboqs */
    const size_t bad_ct[] = {0, 1, exact_ct - 1, exact_ct + 1, exact_ct + 64};
    for (size_t i = 0; i < sizeof(bad_ct) / sizeof(bad_ct[0]); i++) {
        reset_state();
        assert(spec->ios_decaps(ct, bad_ct[i], sk, exact_sk) == NULL);
        assert(g_kem_decaps_calls == 0 && g_alloc_calls == 0);
        assert_no_leaks();
    }

    const size_t bad_sk[] = {0, 1, exact_sk - 1, exact_sk + 1, exact_sk + 64};
    for (size_t i = 0; i < sizeof(bad_sk) / sizeof(bad_sk[0]); i++) {
        reset_state();
        assert(spec->ios_decaps(ct, exact_ct, sk, bad_sk[i]) == NULL);
        assert(g_kem_decaps_calls == 0 && g_alloc_calls == 0);
        assert_no_leaks();
    }

    reset_state();
    assert(spec->ios_decaps(NULL, exact_ct, sk, exact_sk) == NULL);
    assert(spec->ios_decaps(ct, exact_ct, NULL, exact_sk) == NULL);
    assert(g_kem_decaps_calls == 0 && g_alloc_calls == 0);
    assert_no_leaks();

    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(spec->ios_decaps(ct, exact_ct, sk, exact_sk) == NULL);
        assert(g_kem_decaps_calls == 0);
        assert_no_leaks();
    }

    reset_state();
    g_fail_kem_decaps = true;
    assert(spec->ios_decaps(ct, exact_ct, sk, exact_sk) == NULL);
    assert(g_cleanse_calls >= 1 && g_cleanse_bytes >= exact_ss);
    assert_no_leaks();

    reset_state();
    OqsBuffer *ss = spec->ios_decaps(ct, exact_ct, sk, exact_sk);
    assert(ss != NULL && ss->length == exact_ss && g_kem_decaps_calls == 1);
    oqs_free_buffer(ss);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    free(pk);
    free(ct);
    free(sk);

    g_tests_passed++;
    printf("  [PASS] ios_kem_bridge[%s]\n", spec->name);
}

int main(void) {
    init_mock_jni_table();

    printf("Running crypto-agile OQS Android JNI + iOS C bridge security tests...\n");
    for (size_t i = 0; i < sizeof(kSigSpecs) / sizeof(kSigSpecs[0]); i++) {
        run_jni_sig_sign_suite(&kSigSpecs[i]);
        run_jni_sig_verify_suite(&kSigSpecs[i]);
        run_jni_sig_keygen_suite(&kSigSpecs[i]);
        run_ios_sig_suite(&kSigSpecs[i]);
    }
    for (size_t i = 0; i < sizeof(kKemSpecs) / sizeof(kKemSpecs[0]); i++) {
        run_jni_kem_encaps_suite(&kKemSpecs[i]);
        run_jni_kem_decaps_suite(&kKemSpecs[i]);
        run_jni_kem_keygen_suite(&kKemSpecs[i]);
        run_ios_kem_suite(&kKemSpecs[i]);
    }

    reset_state();
    printf("All %d OQS bridge security test suites passed (ML-DSA-65, ML-DSA-87, SLH-DSA-SHA2-128f, ML-KEM-768, ML-KEM-1024).\n",
           g_tests_passed);
    return 0;
}
