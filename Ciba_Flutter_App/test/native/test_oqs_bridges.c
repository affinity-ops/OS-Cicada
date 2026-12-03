/*
 * Security regression test suite for:
 *   - Ciba_Flutter_App/android/app/src/main/cpp/oqs_jni.c
 *   - Ciba_Flutter_App/ios/Runner/OqsBridge.c
 *
 * Verifies all 5 security disclosure fixes:
 *   1. Exact JNI input length validation before GetByteArrayElements / liboqs.
 *   2. JNI NULL and ExceptionCheck guards on every JNI call (no calls with pending exception).
 *   3. Checked native malloc/calloc output buffers and OQS_*_new results.
 *   4. Exact ciphertext_len and secret_key_len validation in oqs_ml_kem768_decaps.
 *   5. Exact public_key_len and signature_len bounds validation in oqs_ml_dsa65_verify.
 *
 * Build and run (from repository root):
 *   clang -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -g \
 *     -I"$(/usr/libexec/java_home)/include" \
 *     -I"$(/usr/libexec/java_home)/include/darwin" \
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

/* ── Instrumented Mock liboqs ───────────────────────────────────────────── */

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
    assert(strcmp(method_name, OQS_SIG_alg_ml_dsa_65) == 0);
    if (g_fail_sig_new) {
        return NULL;
    }
    OQS_SIG *sig = (OQS_SIG *)calloc(1, sizeof(OQS_SIG));
    assert(sig != NULL);
    sig->method_name = OQS_SIG_alg_ml_dsa_65;
    sig->length_public_key = OQS_SIG_ml_dsa_65_length_public_key; /* 1952 */
    sig->length_secret_key = OQS_SIG_ml_dsa_65_length_secret_key; /* 4032 */
    sig->length_signature = OQS_SIG_ml_dsa_65_length_signature;   /* 3309 */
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
    /* Read last byte of secret_key to let ASan catch any under-sized buffer. */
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
    /* Read last byte of public_key to let ASan catch any under-sized buffer. */
    volatile uint8_t probe = public_key[sig->length_public_key - 1];
    (void)probe;
    if (g_fail_sig_verify || signature_len != sig->length_signature) {
        return OQS_ERROR;
    }
    return OQS_SUCCESS;
}

OQS_KEM *OQS_KEM_new(const char *method_name) {
    assert(method_name != NULL);
    assert(strcmp(method_name, OQS_KEM_alg_ml_kem_768) == 0);
    if (g_fail_kem_new) {
        return NULL;
    }
    OQS_KEM *kem = (OQS_KEM *)calloc(1, sizeof(OQS_KEM));
    assert(kem != NULL);
    kem->method_name = OQS_KEM_alg_ml_kem_768;
    kem->length_public_key = OQS_KEM_ml_kem_768_length_public_key;       /* 1184 */
    kem->length_secret_key = OQS_KEM_ml_kem_768_length_secret_key;       /* 2400 */
    kem->length_ciphertext = OQS_KEM_ml_kem_768_length_ciphertext;       /* 1088 */
    kem->length_shared_secret = OQS_KEM_ml_kem_768_length_shared_secret; /* 32 */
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

static struct JNINativeInterface_ g_jni_table;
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
    /* Free mock JNI objects from previous test */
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
    /* Every successful GetByteArrayElements must be matched by ReleaseByteArrayElements */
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

/* ── Test Counter ───────────────────────────────────────────────────────── */

static int g_tests_passed = 0;
#define RUN_TEST(fn) do { \
    reset_state(); \
    fn(); \
    assert_no_leaks(); \
    g_tests_passed++; \
    printf("  [PASS] %s\n", #fn); \
} while (0)

/* ── 1. Android JNI: ML-DSA-65 Sign Tests ───────────────────────────────── */

static void test_jni_mldsa_sign_length_bounds(void) {
    const jsize exact = OQS_SIG_ml_dsa_65_length_secret_key;
    const jsize bad_lengths[] = {0, 1, exact - 1, exact + 1, exact + 1024};

    for (size_t i = 0; i < sizeof(bad_lengths) / sizeof(bad_lengths[0]); i++) {
        reset_state();
        jbyteArray msg = mock_make_byte_array(32, 0x11);
        jbyteArray sk = mock_make_byte_array(bad_lengths[i], 0x22);
        jbyteArray sig = JNI_FN(nativeMlDsa65Sign)(g_env, NULL, msg, sk);

        assert(sig == NULL);
        assert(g_jni.exception_pending);
        assert(strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
        assert(g_jni.get_elems_calls == 0);
        assert(g_sig_sign_calls == 0);
        assert_no_leaks();
    }

    /* Exact length succeeds (including 0-length message) */
    reset_state();
    jbyteArray msg = mock_make_byte_array(64, 0x11);
    jbyteArray sk = mock_make_byte_array(exact, 0x22);
    jbyteArray sig = JNI_FN(nativeMlDsa65Sign)(g_env, NULL, msg, sk);
    assert(sig != NULL);
    assert(!g_jni.exception_pending);
    assert(((MockObj *)sig)->len == OQS_SIG_ml_dsa_65_length_signature);
    assert(g_sig_sign_calls == 1);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    jbyteArray empty_msg = mock_make_byte_array(0, 0x00);
    sk = mock_make_byte_array(exact, 0x22);
    sig = JNI_FN(nativeMlDsa65Sign)(g_env, NULL, empty_msg, sk);
    assert(sig != NULL);
    assert(!g_jni.exception_pending);
    assert(g_sig_sign_calls == 1);
    assert_no_leaks();

    /* NULL arguments rejected */
    reset_state();
    assert(JNI_FN(nativeMlDsa65Sign)(g_env, NULL, NULL, mock_make_byte_array(exact, 0)) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
    assert(g_sig_sign_calls == 0);
    assert_no_leaks();

    reset_state();
    assert(JNI_FN(nativeMlDsa65Sign)(g_env, NULL, mock_make_byte_array(16, 0), NULL) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
    assert(g_sig_sign_calls == 0);
}

static void test_jni_mldsa_sign_fault_injection(void) {
    const jsize exact = OQS_SIG_ml_dsa_65_length_secret_key;

    /* OQS_SIG_new failure */
    reset_state();
    g_fail_sig_new = true;
    assert(JNI_FN(nativeMlDsa65Sign)(g_env, NULL, mock_make_byte_array(16, 1), mock_make_byte_array(exact, 2)) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/RuntimeException") == 0);
    assert(g_sig_sign_calls == 0);
    assert_no_leaks();

    /* GetByteArrayElements failure on msg (#1) and sk (#2) */
    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_jni.fail_get_elems_on = k;
        assert(JNI_FN(nativeMlDsa65Sign)(g_env, NULL, mock_make_byte_array(16, 1), mock_make_byte_array(exact, 2)) == NULL);
        assert(g_jni.exception_pending);
        assert(g_sig_sign_calls == 0);
        assert_no_leaks();
    }

    /* Native malloc OOM failure */
    reset_state();
    g_fail_alloc_on = 1;
    assert(JNI_FN(nativeMlDsa65Sign)(g_env, NULL, mock_make_byte_array(16, 1), mock_make_byte_array(exact, 2)) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/OutOfMemoryError") == 0);
    assert(g_sig_sign_calls == 0);
    assert_no_leaks();

    /* OQS_SIG_sign failure */
    reset_state();
    g_fail_sig_sign = true;
    assert(JNI_FN(nativeMlDsa65Sign)(g_env, NULL, mock_make_byte_array(16, 1), mock_make_byte_array(exact, 2)) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/RuntimeException") == 0);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    /* NewByteArray failure */
    reset_state();
    g_jni.fail_new_byte_array_on = 1;
    assert(JNI_FN(nativeMlDsa65Sign)(g_env, NULL, mock_make_byte_array(16, 1), mock_make_byte_array(exact, 2)) == NULL);
    assert(g_jni.exception_pending);
    assert(g_jni.set_byte_region_calls == 0);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    /* SetByteArrayRegion failure */
    reset_state();
    g_jni.fail_set_byte_region_on = 1;
    assert(JNI_FN(nativeMlDsa65Sign)(g_env, NULL, mock_make_byte_array(16, 1), mock_make_byte_array(exact, 2)) == NULL);
    assert(g_jni.exception_pending);
    assert(g_cleanse_calls >= 1);
}

/* ── 2. Android JNI: ML-DSA-65 Verify Tests ─────────────────────────────── */

static void test_jni_mldsa_verify_length_bounds(void) {
    const jsize exact_pk = OQS_SIG_ml_dsa_65_length_public_key;
    const jsize exact_sig = OQS_SIG_ml_dsa_65_length_signature;
    const jsize bad_pk_lens[] = {0, 1, exact_pk - 1, exact_pk + 1, exact_pk + 512};

    for (size_t i = 0; i < sizeof(bad_pk_lens) / sizeof(bad_pk_lens[0]); i++) {
        reset_state();
        jboolean ok = JNI_FN(nativeMlDsa65Verify)(
            g_env, NULL,
            mock_make_byte_array(32, 1),
            mock_make_byte_array(exact_sig, 2),
            mock_make_byte_array(bad_pk_lens[i], 3)
        );
        assert(ok == JNI_FALSE);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
        assert(g_jni.get_elems_calls == 0);
        assert(g_sig_verify_calls == 0);
        assert_no_leaks();
    }

    /* Signature bounds: 0 and oversized rejected before liboqs */
    const jsize bad_sig_lens[] = {0, exact_sig + 1, exact_sig + 100};
    for (size_t i = 0; i < sizeof(bad_sig_lens) / sizeof(bad_sig_lens[0]); i++) {
        reset_state();
        jboolean ok = JNI_FN(nativeMlDsa65Verify)(
            g_env, NULL,
            mock_make_byte_array(32, 1),
            mock_make_byte_array(bad_sig_lens[i], 2),
            mock_make_byte_array(exact_pk, 3)
        );
        assert(ok == JNI_FALSE);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
        assert(g_jni.get_elems_calls == 0);
        assert(g_sig_verify_calls == 0);
        assert_no_leaks();
    }

    /* Exact pk + exact sig succeeds */
    reset_state();
    jboolean ok = JNI_FN(nativeMlDsa65Verify)(
        g_env, NULL,
        mock_make_byte_array(32, 1),
        mock_make_byte_array(exact_sig, 2),
        mock_make_byte_array(exact_pk, 3)
    );
    assert(ok == JNI_TRUE);
    assert(!g_jni.exception_pending);
    assert(g_sig_verify_calls == 1);
    assert_no_leaks();

    /* GetByteArrayElements fault injection on #1, #2, #3 */
    for (int k = 1; k <= 3; k++) {
        reset_state();
        g_jni.fail_get_elems_on = k;
        ok = JNI_FN(nativeMlDsa65Verify)(
            g_env, NULL,
            mock_make_byte_array(32, 1),
            mock_make_byte_array(exact_sig, 2),
            mock_make_byte_array(exact_pk, 3)
        );
        assert(ok == JNI_FALSE);
        assert(g_jni.exception_pending);
        assert(g_sig_verify_calls == 0);
        assert_no_leaks();
    }
}

/* ── 3. Android JNI: ML-DSA-65 Keygen Tests ─────────────────────────────── */

static void test_jni_mldsa_keygen_and_faults(void) {
    /* Happy path */
    reset_state();
    jobjectArray res = JNI_FN(nativeMlDsa65Keygen)(g_env, NULL);
    assert(res != NULL);
    assert(!g_jni.exception_pending);
    MockObj *arr = (MockObj *)res;
    assert(arr->len == 2);
    assert(arr->elems[0]->len == OQS_SIG_ml_dsa_65_length_public_key);
    assert(arr->elems[1]->len == OQS_SIG_ml_dsa_65_length_secret_key);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    /* malloc OOM on pk (#1) and sk (#2) */
    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(JNI_FN(nativeMlDsa65Keygen)(g_env, NULL) == NULL);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/OutOfMemoryError") == 0);
        assert(g_sig_keypair_calls == 0);
        assert_no_leaks();
    }

    /* JNI faults across FindClass, NewObjectArray, NewByteArray #1/#2, SetByteArrayRegion #1/#2, SetObjectArrayElement #1/#2 */
    reset_state();
    g_jni.fail_find_class_on = 1;
    assert(JNI_FN(nativeMlDsa65Keygen)(g_env, NULL) == NULL);
    assert(g_jni.exception_pending && g_jni.new_obj_array_calls == 0 && g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    g_jni.fail_new_obj_array_on = 1;
    assert(JNI_FN(nativeMlDsa65Keygen)(g_env, NULL) == NULL);
    assert(g_jni.exception_pending && g_jni.new_byte_array_calls == 0 && g_cleanse_calls >= 1);
    assert_no_leaks();

    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_jni.fail_new_byte_array_on = k;
        assert(JNI_FN(nativeMlDsa65Keygen)(g_env, NULL) == NULL);
        assert(g_jni.exception_pending && g_cleanse_calls >= 1);
        assert_no_leaks();

        reset_state();
        g_jni.fail_set_byte_region_on = k;
        assert(JNI_FN(nativeMlDsa65Keygen)(g_env, NULL) == NULL);
        assert(g_jni.exception_pending && g_cleanse_calls >= 1);
        assert_no_leaks();

        reset_state();
        g_jni.fail_set_obj_elem_on = k;
        assert(JNI_FN(nativeMlDsa65Keygen)(g_env, NULL) == NULL);
        assert(g_jni.exception_pending && g_cleanse_calls >= 1);
        assert_no_leaks();
    }
}

/* ── 4. Android JNI: ML-KEM-768 Encaps Tests ────────────────────────────── */

static void test_jni_mlkem_encaps_length_bounds_and_faults(void) {
    const jsize exact_pk = OQS_KEM_ml_kem_768_length_public_key;
    const jsize bad_lens[] = {0, 1, exact_pk - 1, exact_pk + 1, exact_pk + 512};

    for (size_t i = 0; i < sizeof(bad_lens) / sizeof(bad_lens[0]); i++) {
        reset_state();
        jobjectArray res = JNI_FN(nativeMlKem768Encaps)(g_env, NULL, mock_make_byte_array(bad_lens[i], 0x33));
        assert(res == NULL);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
        assert(g_jni.get_elems_calls == 0);
        assert(g_kem_encaps_calls == 0);
        assert_no_leaks();
    }

    /* Exact public key succeeds */
    reset_state();
    jobjectArray res = JNI_FN(nativeMlKem768Encaps)(g_env, NULL, mock_make_byte_array(exact_pk, 0x33));
    assert(res != NULL);
    assert(!g_jni.exception_pending);
    MockObj *arr = (MockObj *)res;
    assert(arr->len == 2);
    assert(arr->elems[0]->len == OQS_KEM_ml_kem_768_length_ciphertext);
    assert(arr->elems[1]->len == OQS_KEM_ml_kem_768_length_shared_secret);
    assert(g_kem_encaps_calls == 1);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    /* OOM on ct (#1) and ss (#2) */
    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(JNI_FN(nativeMlKem768Encaps)(g_env, NULL, mock_make_byte_array(exact_pk, 0x33)) == NULL);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/OutOfMemoryError") == 0);
        assert(g_kem_encaps_calls == 0);
        assert_no_leaks();
    }

    /* JNI faults */
    reset_state();
    g_jni.fail_get_elems_on = 1;
    assert(JNI_FN(nativeMlKem768Encaps)(g_env, NULL, mock_make_byte_array(exact_pk, 0x33)) == NULL);
    assert(g_jni.exception_pending && g_kem_encaps_calls == 0);
    assert_no_leaks();

    reset_state();
    g_jni.fail_find_class_on = 1;
    assert(JNI_FN(nativeMlKem768Encaps)(g_env, NULL, mock_make_byte_array(exact_pk, 0x33)) == NULL);
    assert(g_jni.exception_pending && g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    g_jni.fail_set_obj_elem_on = 2;
    assert(JNI_FN(nativeMlKem768Encaps)(g_env, NULL, mock_make_byte_array(exact_pk, 0x33)) == NULL);
    assert(g_jni.exception_pending && g_cleanse_calls >= 1);
}

/* ── 5. Android JNI: ML-KEM-768 Decaps Tests ────────────────────────────── */

static void test_jni_mlkem_decaps_length_bounds_and_faults(void) {
    const jsize exact_ct = OQS_KEM_ml_kem_768_length_ciphertext;
    const jsize exact_sk = OQS_KEM_ml_kem_768_length_secret_key;

    /* Bad ciphertext lengths */
    const jsize bad_ct[] = {0, 1, exact_ct - 1, exact_ct + 1, exact_ct + 256};
    for (size_t i = 0; i < sizeof(bad_ct) / sizeof(bad_ct[0]); i++) {
        reset_state();
        jbyteArray ss = JNI_FN(nativeMlKem768Decaps)(
            g_env, NULL,
            mock_make_byte_array(bad_ct[i], 0x44),
            mock_make_byte_array(exact_sk, 0x55)
        );
        assert(ss == NULL);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
        assert(g_jni.get_elems_calls == 0);
        assert(g_kem_decaps_calls == 0);
        assert_no_leaks();
    }

    /* Bad secret key lengths */
    const jsize bad_sk[] = {0, 1, exact_sk - 1, exact_sk + 1, exact_sk + 256};
    for (size_t i = 0; i < sizeof(bad_sk) / sizeof(bad_sk[0]); i++) {
        reset_state();
        jbyteArray ss = JNI_FN(nativeMlKem768Decaps)(
            g_env, NULL,
            mock_make_byte_array(exact_ct, 0x44),
            mock_make_byte_array(bad_sk[i], 0x55)
        );
        assert(ss == NULL);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/IllegalArgumentException") == 0);
        assert(g_jni.get_elems_calls == 0);
        assert(g_kem_decaps_calls == 0);
        assert_no_leaks();
    }

    /* Exact lengths succeed */
    reset_state();
    jbyteArray ss = JNI_FN(nativeMlKem768Decaps)(
        g_env, NULL,
        mock_make_byte_array(exact_ct, 0x44),
        mock_make_byte_array(exact_sk, 0x55)
    );
    assert(ss != NULL);
    assert(!g_jni.exception_pending);
    assert(((MockObj *)ss)->len == OQS_KEM_ml_kem_768_length_shared_secret);
    assert(g_kem_decaps_calls == 1);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    /* OOM on ss allocation */
    reset_state();
    g_fail_alloc_on = 1;
    assert(JNI_FN(nativeMlKem768Decaps)(g_env, NULL, mock_make_byte_array(exact_ct, 1), mock_make_byte_array(exact_sk, 2)) == NULL);
    assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/OutOfMemoryError") == 0);
    assert(g_kem_decaps_calls == 0);
    assert_no_leaks();

    /* JNI faults */
    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_jni.fail_get_elems_on = k;
        assert(JNI_FN(nativeMlKem768Decaps)(g_env, NULL, mock_make_byte_array(exact_ct, 1), mock_make_byte_array(exact_sk, 2)) == NULL);
        assert(g_jni.exception_pending && g_kem_decaps_calls == 0);
        assert_no_leaks();
    }

    reset_state();
    g_jni.fail_new_byte_array_on = 1;
    assert(JNI_FN(nativeMlKem768Decaps)(g_env, NULL, mock_make_byte_array(exact_ct, 1), mock_make_byte_array(exact_sk, 2)) == NULL);
    assert(g_jni.exception_pending && g_jni.set_byte_region_calls == 0 && g_cleanse_calls >= 1);
    assert_no_leaks();

    reset_state();
    g_jni.fail_set_byte_region_on = 1;
    assert(JNI_FN(nativeMlKem768Decaps)(g_env, NULL, mock_make_byte_array(exact_ct, 1), mock_make_byte_array(exact_sk, 2)) == NULL);
    assert(g_jni.exception_pending && g_cleanse_calls >= 1);
}

/* ── 6. Android JNI: ML-KEM-768 Keygen Tests ────────────────────────────── */

static void test_jni_mlkem_keygen_and_faults(void) {
    reset_state();
    jobjectArray res = JNI_FN(nativeMlKem768Keygen)(g_env, NULL);
    assert(res != NULL);
    assert(!g_jni.exception_pending);
    MockObj *arr = (MockObj *)res;
    assert(arr->len == 2);
    assert(arr->elems[0]->len == OQS_KEM_ml_kem_768_length_public_key);
    assert(arr->elems[1]->len == OQS_KEM_ml_kem_768_length_secret_key);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(JNI_FN(nativeMlKem768Keygen)(g_env, NULL) == NULL);
        assert(g_jni.exception_pending && strcmp(g_jni.exception_class, "java/lang/OutOfMemoryError") == 0);
        assert(g_kem_keypair_calls == 0);
        assert_no_leaks();
    }

    reset_state();
    g_jni.fail_set_obj_elem_on = 1;
    assert(JNI_FN(nativeMlKem768Keygen)(g_env, NULL) == NULL);
    assert(g_jni.exception_pending && g_cleanse_calls >= 1);
}

/* ── 7. iOS C Bridge: ML-DSA-65 Sign & Verify Tests ─────────────────────── */

static void test_ios_mldsa_sign_bounds(void) {
    const size_t exact_sk = OQS_SIG_ml_dsa_65_length_secret_key;
    uint8_t msg[32] = {0};
    uint8_t *buf = (uint8_t *)malloc(exact_sk + 64);
    assert(buf != NULL);
    memset(buf, 0x42, exact_sk + 64);

    const size_t bad_lens[] = {0, 1, exact_sk - 1, exact_sk + 1, exact_sk + 64};
    for (size_t i = 0; i < sizeof(bad_lens) / sizeof(bad_lens[0]); i++) {
        reset_state();
        assert(oqs_ml_dsa65_sign(msg, sizeof(msg), buf, bad_lens[i]) == NULL);
        assert(g_sig_sign_calls == 0);
        assert_no_leaks();
    }

    /* NULL inputs rejected */
    reset_state();
    assert(oqs_ml_dsa65_sign(NULL, sizeof(msg), buf, exact_sk) == NULL);
    assert(oqs_ml_dsa65_sign(msg, sizeof(msg), NULL, exact_sk) == NULL);
    assert(g_sig_sign_calls == 0);
    assert_no_leaks();

    /* Exact length succeeds */
    reset_state();
    OqsBuffer *sig = oqs_ml_dsa65_sign(msg, sizeof(msg), buf, exact_sk);
    assert(sig != NULL);
    assert(sig->length == OQS_SIG_ml_dsa_65_length_signature);
    assert(g_sig_sign_calls == 1);
    oqs_free_buffer(sig);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    /* OQS_SIG_sign failure cleanses full allocated signature buffer */
    reset_state();
    g_fail_sig_sign = true;
    assert(oqs_ml_dsa65_sign(msg, sizeof(msg), buf, exact_sk) == NULL);
    assert(g_cleanse_calls >= 1);
    assert(g_cleanse_bytes >= OQS_SIG_ml_dsa_65_length_signature);
    assert_no_leaks();

    free(buf);
}

static void test_ios_mldsa_verify_bounds(void) {
    const size_t exact_pk = OQS_SIG_ml_dsa_65_length_public_key;
    const size_t exact_sig = OQS_SIG_ml_dsa_65_length_signature;
    uint8_t msg[32] = {0};
    uint8_t *pk = (uint8_t *)malloc(exact_pk + 64);
    uint8_t *sig = (uint8_t *)malloc(exact_sig + 64);
    assert(pk != NULL && sig != NULL);
    memset(pk, 0x11, exact_pk + 64);
    memset(sig, 0x22, exact_sig + 64);

    /* Short and oversized public keys MUST be rejected before OQS_SIG_verify */
    const size_t bad_pk[] = {0, 1, exact_pk - 1, exact_pk + 1, exact_pk + 64};
    for (size_t i = 0; i < sizeof(bad_pk) / sizeof(bad_pk[0]); i++) {
        reset_state();
        int valid = oqs_ml_dsa65_verify(msg, sizeof(msg), sig, exact_sig, pk, bad_pk[i]);
        assert(valid == 0);
        assert(g_sig_verify_calls == 0);
        assert_no_leaks();
    }

    /* Empty (0) and oversized (> length_signature) signatures rejected before OQS_SIG_verify */
    const size_t bad_sig[] = {0, exact_sig + 1, exact_sig + 64};
    for (size_t i = 0; i < sizeof(bad_sig) / sizeof(bad_sig[0]); i++) {
        reset_state();
        int valid = oqs_ml_dsa65_verify(msg, sizeof(msg), sig, bad_sig[i], pk, exact_pk);
        assert(valid == 0);
        assert(g_sig_verify_calls == 0);
        assert_no_leaks();
    }

    /* NULL pointers rejected before OQS_SIG_verify */
    reset_state();
    assert(oqs_ml_dsa65_verify(NULL, sizeof(msg), sig, exact_sig, pk, exact_pk) == 0);
    assert(oqs_ml_dsa65_verify(msg, sizeof(msg), NULL, exact_sig, pk, exact_pk) == 0);
    assert(oqs_ml_dsa65_verify(msg, sizeof(msg), sig, exact_sig, NULL, exact_pk) == 0);
    assert(g_sig_verify_calls == 0);
    assert_no_leaks();

    /* Exact public key + exact signature succeeds */
    reset_state();
    int valid = oqs_ml_dsa65_verify(msg, sizeof(msg), sig, exact_sig, pk, exact_pk);
    assert(valid == 1);
    assert(g_sig_verify_calls == 1);
    assert_no_leaks();

    free(pk);
    free(sig);
}

/* ── 8. iOS C Bridge: ML-KEM-768 Encaps & Decaps Tests ──────────────────── */

static void test_ios_mlkem_encaps_bounds(void) {
    const size_t exact_pk = OQS_KEM_ml_kem_768_length_public_key;
    uint8_t *pk = (uint8_t *)malloc(exact_pk + 64);
    assert(pk != NULL);
    memset(pk, 0x33, exact_pk + 64);

    const size_t bad_pk[] = {0, 1, exact_pk - 1, exact_pk + 1, exact_pk + 64};
    for (size_t i = 0; i < sizeof(bad_pk) / sizeof(bad_pk[0]); i++) {
        reset_state();
        assert(oqs_ml_kem768_encaps(pk, bad_pk[i]) == NULL);
        assert(g_kem_encaps_calls == 0);
        assert(g_alloc_calls == 0);
        assert_no_leaks();
    }

    /* NULL pointer rejected */
    reset_state();
    assert(oqs_ml_kem768_encaps(NULL, exact_pk) == NULL);
    assert(g_kem_encaps_calls == 0);
    assert_no_leaks();

    /* Exact length succeeds */
    reset_state();
    OqsEncapsResult *er = oqs_ml_kem768_encaps(pk, exact_pk);
    assert(er != NULL);
    assert(er->ciphertext_length == OQS_KEM_ml_kem_768_length_ciphertext);
    assert(er->shared_secret_length == OQS_KEM_ml_kem_768_length_shared_secret);
    assert(g_kem_encaps_calls == 1);
    oqs_free_encaps(er);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    free(pk);
}

static void test_ios_mlkem_decaps_bounds(void) {
    const size_t exact_ct = OQS_KEM_ml_kem_768_length_ciphertext;
    const size_t exact_sk = OQS_KEM_ml_kem_768_length_secret_key;
    uint8_t *ct = (uint8_t *)malloc(exact_ct + 64);
    uint8_t *sk = (uint8_t *)malloc(exact_sk + 64);
    assert(ct != NULL && sk != NULL);
    memset(ct, 0x44, exact_ct + 64);
    memset(sk, 0x55, exact_sk + 64);

    /* Short and oversized ciphertext lengths rejected BEFORE allocation or liboqs */
    const size_t bad_ct[] = {0, 1, exact_ct - 1, exact_ct + 1, exact_ct + 64};
    for (size_t i = 0; i < sizeof(bad_ct) / sizeof(bad_ct[0]); i++) {
        reset_state();
        assert(oqs_ml_kem768_decaps(ct, bad_ct[i], sk, exact_sk) == NULL);
        assert(g_kem_decaps_calls == 0);
        assert(g_alloc_calls == 0);
        assert_no_leaks();
    }

    /* Short and oversized secret key lengths rejected BEFORE allocation or liboqs */
    const size_t bad_sk[] = {0, 1, exact_sk - 1, exact_sk + 1, exact_sk + 64};
    for (size_t i = 0; i < sizeof(bad_sk) / sizeof(bad_sk[0]); i++) {
        reset_state();
        assert(oqs_ml_kem768_decaps(ct, exact_ct, sk, bad_sk[i]) == NULL);
        assert(g_kem_decaps_calls == 0);
        assert(g_alloc_calls == 0);
        assert_no_leaks();
    }

    /* NULL pointers rejected */
    reset_state();
    assert(oqs_ml_kem768_decaps(NULL, exact_ct, sk, exact_sk) == NULL);
    assert(oqs_ml_kem768_decaps(ct, exact_ct, NULL, exact_sk) == NULL);
    assert(g_kem_decaps_calls == 0);
    assert(g_alloc_calls == 0);
    assert_no_leaks();

    /* OOM on calloc (#1) and malloc (#2) */
    for (int k = 1; k <= 2; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(oqs_ml_kem768_decaps(ct, exact_ct, sk, exact_sk) == NULL);
        assert(g_kem_decaps_calls == 0);
        assert_no_leaks();
    }

    /* OQS_KEM_decaps failure cleanses shared secret */
    reset_state();
    g_fail_kem_decaps = true;
    assert(oqs_ml_kem768_decaps(ct, exact_ct, sk, exact_sk) == NULL);
    assert(g_cleanse_calls >= 1);
    assert(g_cleanse_bytes >= OQS_KEM_ml_kem_768_length_shared_secret);
    assert_no_leaks();

    /* Exact lengths succeed */
    reset_state();
    OqsBuffer *ss = oqs_ml_kem768_decaps(ct, exact_ct, sk, exact_sk);
    assert(ss != NULL);
    assert(ss->length == OQS_KEM_ml_kem_768_length_shared_secret);
    assert(g_kem_decaps_calls == 1);
    oqs_free_buffer(ss);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    free(ct);
    free(sk);
}

static void test_ios_keygen_oom_and_success(void) {
    /* ML-DSA-65 keygen */
    reset_state();
    OqsKeyPair *dsa = oqs_ml_dsa65_keygen();
    assert(dsa != NULL);
    assert(dsa->public_key_length == OQS_SIG_ml_dsa_65_length_public_key);
    assert(dsa->secret_key_length == OQS_SIG_ml_dsa_65_length_secret_key);
    oqs_free_keypair(dsa);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    for (int k = 1; k <= 3; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(oqs_ml_dsa65_keygen() == NULL);
        assert(g_sig_keypair_calls == 0);
        assert_no_leaks();
    }

    /* ML-KEM-768 keygen */
    reset_state();
    OqsKeyPair *kem = oqs_ml_kem768_keygen();
    assert(kem != NULL);
    assert(kem->public_key_length == OQS_KEM_ml_kem_768_length_public_key);
    assert(kem->secret_key_length == OQS_KEM_ml_kem_768_length_secret_key);
    oqs_free_keypair(kem);
    assert(g_cleanse_calls >= 1);
    assert_no_leaks();

    for (int k = 1; k <= 3; k++) {
        reset_state();
        g_fail_alloc_on = k;
        assert(oqs_ml_kem768_keygen() == NULL);
        assert(g_kem_keypair_calls == 0);
        assert_no_leaks();
    }
}

int main(void) {
    init_mock_jni_table();

    printf("Running OQS Android JNI + iOS C bridge security tests...\n");
    RUN_TEST(test_jni_mldsa_sign_length_bounds);
    RUN_TEST(test_jni_mldsa_sign_fault_injection);
    RUN_TEST(test_jni_mldsa_verify_length_bounds);
    RUN_TEST(test_jni_mldsa_keygen_and_faults);
    RUN_TEST(test_jni_mlkem_encaps_length_bounds_and_faults);
    RUN_TEST(test_jni_mlkem_decaps_length_bounds_and_faults);
    RUN_TEST(test_jni_mlkem_keygen_and_faults);
    RUN_TEST(test_ios_mldsa_sign_bounds);
    RUN_TEST(test_ios_mldsa_verify_bounds);
    RUN_TEST(test_ios_mlkem_encaps_bounds);
    RUN_TEST(test_ios_mlkem_decaps_bounds);
    RUN_TEST(test_ios_keygen_oom_and_success);

    reset_state();
    printf("All %d OQS bridge security test suites passed.\n", g_tests_passed);
    return 0;
}
