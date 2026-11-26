/**
 * @file x3t_thread.c
 * @brief Cross-platform thread, monotonic time, TLS, and synchronization implementation.
 */

#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "x3t_thread.h"
#include "x3t_time.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#if defined(__cplusplus)
    /* C++11 native static_assert / alignof */
#elif defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#  include <stdalign.h>
#  if !defined(static_assert)
#    define static_assert _Static_assert
#  endif
#elif defined(_MSC_VER)
#  if !defined(alignof)
#    define alignof(t) __alignof(t)
#  endif
#  if !defined(static_assert)
#    define static_assert(expr, msg) typedef char __x3t_thread_sa_##__LINE__[(expr) ? 1 : -1]
#  endif
#else
#  if !defined(alignof)
#    define alignof(t) _Alignof(t)
#  endif
#  if !defined(static_assert)
#    define static_assert(expr, msg) typedef char __x3t_thread_sa_##__LINE__[(expr) ? 1 : -1]
#  endif
#endif

typedef struct x3t_thread_start_ctx {
    x3t_thread_fn_t fn;
    void*           arg;
} x3t_thread_start_ctx_t;

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <process.h>

/* ========================================================================= */
/* Monotonic Clock Time (Win32)                                              */
/* ========================================================================= */

static INIT_ONCE g_qpc_freq_once = INIT_ONCE_STATIC_INIT;
static uint64_t  g_qpc_freq      = 0;

static BOOL CALLBACK x3t_init_qpc_freq(PINIT_ONCE once, PVOID param, PVOID* ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    LARGE_INTEGER freq;
    if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0)
        g_qpc_freq = (uint64_t)freq.QuadPart;
    return TRUE;
}

uint64_t x3t_time_us(void) {
    InitOnceExecuteOnce(&g_qpc_freq_once, x3t_init_qpc_freq, NULL, NULL);
    if (g_qpc_freq == 0)
        return 0;

    LARGE_INTEGER counter;
    if (!QueryPerformanceCounter(&counter) || counter.QuadPart < 0)
        return 0;

    uint64_t t = (uint64_t)counter.QuadPart;
    uint64_t f = g_qpc_freq;
    uint64_t sec = t / f;
    uint64_t rem = t % f;
    uint64_t rem_us = (rem <= UINT64_MAX / 1000000ULL)
        ? ((rem * 1000000ULL) / f)
        : (rem / (f / 1000000ULL));
    return (sec * 1000000ULL) + rem_us;
}

uint64_t x3t_time_ms(void) {
    return x3t_time_us() / 1000ULL;
}

/* ========================================================================= */
/* Threads & Affinity (Win32)                                                */
/* ========================================================================= */

struct x3t_thread {
    HANDLE       handle;
    unsigned int id;
    bool         joined;
};

static unsigned __stdcall win32_thread_thunk(void* param) {
    x3t_thread_start_ctx_t* ctx = (x3t_thread_start_ctx_t*)param;
    assert(ctx && ctx->fn && "thread start context must be valid (contract violation)");
    x3t_thread_fn_t fn = ctx->fn;
    void* arg = ctx->arg;
    free(ctx);
    fn(arg);
    return 0;
}

x3t_thread_t* x3t_thread_create(x3t_thread_fn_t fn, void* arg) {
    assert(fn && "fn must not be NULL (contract violation)");
    if (!fn)
        return NULL;

    x3t_thread_t* t = (x3t_thread_t*)malloc(sizeof(x3t_thread_t));
    if (!t)
        return NULL;

    x3t_thread_start_ctx_t* ctx = (x3t_thread_start_ctx_t*)malloc(sizeof(x3t_thread_start_ctx_t));
    if (!ctx) {
        free(t);
        return NULL;
    }

    ctx->fn = fn;
    ctx->arg = arg;
    t->joined = false;
    t->id = 0;
    t->handle = (HANDLE)_beginthreadex(NULL, 0, win32_thread_thunk, ctx, 0, &t->id);
    if (!t->handle) {
        free(ctx);
        free(t);
        return NULL;
    }

    return t;
}

static bool win32_set_thread_affinity(HANDLE handle, uint32_t cpu_core_id) {
    WORD group_count = GetActiveProcessorGroupCount();
    WORD target_group = 0;
    uint32_t target_core = cpu_core_id;
    bool found = false;

    for (WORD g = 0; g < group_count; ++g) {
        DWORD count_in_g = GetActiveProcessorCount(g);
        if (target_core < count_in_g) {
            target_group = g;
            found = true;
            break;
        }
        target_core -= count_in_g;
    }

    if (!found)
        return false;

    if (target_core < (sizeof(KAFFINITY) * 8)) {
        GROUP_AFFINITY ga;
        memset(&ga, 0, sizeof(ga));
        ga.Mask = ((KAFFINITY)1) << target_core;
        ga.Group = target_group;
        if (SetThreadGroupAffinity(handle, &ga, NULL) != 0)
            return true;
    }

    if (target_group == 0 && cpu_core_id < (sizeof(DWORD_PTR) * 8)) {
        DWORD_PTR mask = ((DWORD_PTR)1) << cpu_core_id;
        return SetThreadAffinityMask(handle, mask) != 0;
    }

    return false;
}

bool x3t_thread_set_affinity(x3t_thread_t* thread, uint32_t cpu_core_id) {
    assert(thread && "thread must not be NULL (contract violation)");
    assert(thread->handle && "thread->handle must not be NULL (contract violation)");
    return win32_set_thread_affinity(thread->handle, cpu_core_id);
}

bool x3t_set_current_thread_affinity(uint32_t cpu_core_id) {
    return win32_set_thread_affinity(GetCurrentThread(), cpu_core_id);
}

bool x3t_thread_join(x3t_thread_t* thread) {
    assert(thread && "thread must not be NULL (contract violation)");
    assert(thread->handle && "thread->handle must not be NULL (contract violation)");

    if (thread->joined)
        return true;
    DWORD res = WaitForSingleObject(thread->handle, INFINITE);
    if (res == WAIT_OBJECT_0) {
        thread->joined = true;
        return true;
    }
    return false;
}

void x3t_thread_destroy(x3t_thread_t* thread) {
    if (!thread)
        return;
    if (thread->handle) {
        CloseHandle(thread->handle);
        thread->handle = NULL;
    }
    free(thread);
}

uint64_t x3t_thread_get_id(const x3t_thread_t* thread) {
    assert(thread && "thread must not be NULL (contract violation)");
    return (uint64_t)thread->id;
}

uint64_t x3t_thread_get_current_id(void) {
    return (uint64_t)GetCurrentThreadId();
}

uint32_t x3t_hardware_concurrency(void) {
    DWORD count = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    if (count == 0) {
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        count = (DWORD)si.dwNumberOfProcessors;
    }
    return count > 0 ? (uint32_t)count : 1;
}

uint32_t x3t_get_processor_count(void) {
    return x3t_hardware_concurrency();
}

void x3t_thread_yield(void) {
    SwitchToThread();
}

void x3t_thread_sleep_ms(uint32_t ms) {
    Sleep(ms);
}

/* ========================================================================= */
/* Thread Local Storage (Win32 FLS with POSIX-parity destroy semantics)      */
/* ========================================================================= */

#define X3T_WIN32_TLS_MAX_DTOR_SLOTS 128u

typedef struct x3t_win32_tls_slot {
    DWORD                   fls_idx;
    volatile LONG           in_use;
    volatile LONG           destroying;
    x3t_tls_destructor_fn_t dtor;
} x3t_win32_tls_slot_t;

static INIT_ONCE            g_tls_table_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION     g_tls_table_cs;
static x3t_win32_tls_slot_t g_tls_slots[X3T_WIN32_TLS_MAX_DTOR_SLOTS];

static BOOL CALLBACK x3t_win32_tls_table_init(PINIT_ONCE once, PVOID param, PVOID* ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    InitializeCriticalSection(&g_tls_table_cs);
    for (size_t i = 0; i < X3T_WIN32_TLS_MAX_DTOR_SLOTS; ++i) {
        g_tls_slots[i].fls_idx = FLS_OUT_OF_INDEXES;
        g_tls_slots[i].in_use = 0;
        g_tls_slots[i].destroying = 0;
        g_tls_slots[i].dtor = NULL;
    }
    return TRUE;
}

static void win32_tls_dispatch(size_t slot_idx, void* val) {
    if (!val)
        return;
    if (InterlockedCompareExchange(&g_tls_slots[slot_idx].destroying, 0, 0) != 0)
        return;
    x3t_tls_destructor_fn_t fn = g_tls_slots[slot_idx].dtor;
    if (fn)
        fn(val);
}

#define X3T_DEF_TLS_TRAMP(n) \
    static VOID WINAPI win32_tls_tramp_##n(PVOID val) { win32_tls_dispatch((size_t)(n), val); }

#define X3T_DEF_TLS_TRAMP_8(n0, n1, n2, n3, n4, n5, n6, n7) \
    X3T_DEF_TLS_TRAMP(n0) X3T_DEF_TLS_TRAMP(n1) X3T_DEF_TLS_TRAMP(n2) X3T_DEF_TLS_TRAMP(n3) \
    X3T_DEF_TLS_TRAMP(n4) X3T_DEF_TLS_TRAMP(n5) X3T_DEF_TLS_TRAMP(n6) X3T_DEF_TLS_TRAMP(n7)

X3T_DEF_TLS_TRAMP_8(0, 1, 2, 3, 4, 5, 6, 7)
X3T_DEF_TLS_TRAMP_8(8, 9, 10, 11, 12, 13, 14, 15)
X3T_DEF_TLS_TRAMP_8(16, 17, 18, 19, 20, 21, 22, 23)
X3T_DEF_TLS_TRAMP_8(24, 25, 26, 27, 28, 29, 30, 31)
X3T_DEF_TLS_TRAMP_8(32, 33, 34, 35, 36, 37, 38, 39)
X3T_DEF_TLS_TRAMP_8(40, 41, 42, 43, 44, 45, 46, 47)
X3T_DEF_TLS_TRAMP_8(48, 49, 50, 51, 52, 53, 54, 55)
X3T_DEF_TLS_TRAMP_8(56, 57, 58, 59, 60, 61, 62, 63)
X3T_DEF_TLS_TRAMP_8(64, 65, 66, 67, 68, 69, 70, 71)
X3T_DEF_TLS_TRAMP_8(72, 73, 74, 75, 76, 77, 78, 79)
X3T_DEF_TLS_TRAMP_8(80, 81, 82, 83, 84, 85, 86, 87)
X3T_DEF_TLS_TRAMP_8(88, 89, 90, 91, 92, 93, 94, 95)
X3T_DEF_TLS_TRAMP_8(96, 97, 98, 99, 100, 101, 102, 103)
X3T_DEF_TLS_TRAMP_8(104, 105, 106, 107, 108, 109, 110, 111)
X3T_DEF_TLS_TRAMP_8(112, 113, 114, 115, 116, 117, 118, 119)
X3T_DEF_TLS_TRAMP_8(120, 121, 122, 123, 124, 125, 126, 127)

static const PFLS_CALLBACK_FUNCTION g_tls_trampolines[X3T_WIN32_TLS_MAX_DTOR_SLOTS] = {
    win32_tls_tramp_0,   win32_tls_tramp_1,   win32_tls_tramp_2,   win32_tls_tramp_3,
    win32_tls_tramp_4,   win32_tls_tramp_5,   win32_tls_tramp_6,   win32_tls_tramp_7,
    win32_tls_tramp_8,   win32_tls_tramp_9,   win32_tls_tramp_10,  win32_tls_tramp_11,
    win32_tls_tramp_12,  win32_tls_tramp_13,  win32_tls_tramp_14,  win32_tls_tramp_15,
    win32_tls_tramp_16,  win32_tls_tramp_17,  win32_tls_tramp_18,  win32_tls_tramp_19,
    win32_tls_tramp_20,  win32_tls_tramp_21,  win32_tls_tramp_22,  win32_tls_tramp_23,
    win32_tls_tramp_24,  win32_tls_tramp_25,  win32_tls_tramp_26,  win32_tls_tramp_27,
    win32_tls_tramp_28,  win32_tls_tramp_29,  win32_tls_tramp_30,  win32_tls_tramp_31,
    win32_tls_tramp_32,  win32_tls_tramp_33,  win32_tls_tramp_34,  win32_tls_tramp_35,
    win32_tls_tramp_36,  win32_tls_tramp_37,  win32_tls_tramp_38,  win32_tls_tramp_39,
    win32_tls_tramp_40,  win32_tls_tramp_41,  win32_tls_tramp_42,  win32_tls_tramp_43,
    win32_tls_tramp_44,  win32_tls_tramp_45,  win32_tls_tramp_46,  win32_tls_tramp_47,
    win32_tls_tramp_48,  win32_tls_tramp_49,  win32_tls_tramp_50,  win32_tls_tramp_51,
    win32_tls_tramp_52,  win32_tls_tramp_53,  win32_tls_tramp_54,  win32_tls_tramp_55,
    win32_tls_tramp_56,  win32_tls_tramp_57,  win32_tls_tramp_58,  win32_tls_tramp_59,
    win32_tls_tramp_60,  win32_tls_tramp_61,  win32_tls_tramp_62,  win32_tls_tramp_63,
    win32_tls_tramp_64,  win32_tls_tramp_65,  win32_tls_tramp_66,  win32_tls_tramp_67,
    win32_tls_tramp_68,  win32_tls_tramp_69,  win32_tls_tramp_70,  win32_tls_tramp_71,
    win32_tls_tramp_72,  win32_tls_tramp_73,  win32_tls_tramp_74,  win32_tls_tramp_75,
    win32_tls_tramp_76,  win32_tls_tramp_77,  win32_tls_tramp_78,  win32_tls_tramp_79,
    win32_tls_tramp_80,  win32_tls_tramp_81,  win32_tls_tramp_82,  win32_tls_tramp_83,
    win32_tls_tramp_84,  win32_tls_tramp_85,  win32_tls_tramp_86,  win32_tls_tramp_87,
    win32_tls_tramp_88,  win32_tls_tramp_89,  win32_tls_tramp_90,  win32_tls_tramp_91,
    win32_tls_tramp_92,  win32_tls_tramp_93,  win32_tls_tramp_94,  win32_tls_tramp_95,
    win32_tls_tramp_96,  win32_tls_tramp_97,  win32_tls_tramp_98,  win32_tls_tramp_99,
    win32_tls_tramp_100, win32_tls_tramp_101, win32_tls_tramp_102, win32_tls_tramp_103,
    win32_tls_tramp_104, win32_tls_tramp_105, win32_tls_tramp_106, win32_tls_tramp_107,
    win32_tls_tramp_108, win32_tls_tramp_109, win32_tls_tramp_110, win32_tls_tramp_111,
    win32_tls_tramp_112, win32_tls_tramp_113, win32_tls_tramp_114, win32_tls_tramp_115,
    win32_tls_tramp_116, win32_tls_tramp_117, win32_tls_tramp_118, win32_tls_tramp_119,
    win32_tls_tramp_120, win32_tls_tramp_121, win32_tls_tramp_122, win32_tls_tramp_123,
    win32_tls_tramp_124, win32_tls_tramp_125, win32_tls_tramp_126, win32_tls_tramp_127
};

#undef X3T_DEF_TLS_TRAMP_8
#undef X3T_DEF_TLS_TRAMP

bool x3t_tls_create(x3t_tls_key_t* out_key, x3t_tls_destructor_fn_t destructor) {
    assert(out_key && "out_key must not be NULL (contract violation)");
    if (!out_key)
        return false;

    if (!destructor) {
        DWORD idx = FlsAlloc(NULL);
        if (idx == FLS_OUT_OF_INDEXES) {
            *out_key = X3T_TLS_INVALID_KEY;
            return false;
        }
        *out_key = (x3t_tls_key_t)idx;
        return true;
    }

    InitOnceExecuteOnce(&g_tls_table_once, x3t_win32_tls_table_init, NULL, NULL);
    EnterCriticalSection(&g_tls_table_cs);

    size_t slot_idx = X3T_WIN32_TLS_MAX_DTOR_SLOTS;
    for (size_t i = 0; i < X3T_WIN32_TLS_MAX_DTOR_SLOTS; ++i) {
        if (g_tls_slots[i].in_use == 0) {
            slot_idx = i;
            break;
        }
    }

    if (slot_idx == X3T_WIN32_TLS_MAX_DTOR_SLOTS) {
        LeaveCriticalSection(&g_tls_table_cs);
        *out_key = X3T_TLS_INVALID_KEY;
        return false;
    }

    g_tls_slots[slot_idx].dtor = destructor;
    InterlockedExchange(&g_tls_slots[slot_idx].destroying, 0);
    g_tls_slots[slot_idx].in_use = 1;

    DWORD idx = FlsAlloc(g_tls_trampolines[slot_idx]);
    if (idx == FLS_OUT_OF_INDEXES) {
        g_tls_slots[slot_idx].dtor = NULL;
        g_tls_slots[slot_idx].in_use = 0;
        LeaveCriticalSection(&g_tls_table_cs);
        *out_key = X3T_TLS_INVALID_KEY;
        return false;
    }

    g_tls_slots[slot_idx].fls_idx = idx;
    LeaveCriticalSection(&g_tls_table_cs);

    *out_key = (x3t_tls_key_t)idx;
    return true;
}

bool x3t_tls_destroy(x3t_tls_key_t key) {
    assert(key != X3T_TLS_INVALID_KEY && "key must not be invalid (contract violation)");
    if (key == X3T_TLS_INVALID_KEY)
        return false;

    DWORD fls_idx = (DWORD)key;
    InitOnceExecuteOnce(&g_tls_table_once, x3t_win32_tls_table_init, NULL, NULL);

    size_t slot_idx = X3T_WIN32_TLS_MAX_DTOR_SLOTS;
    EnterCriticalSection(&g_tls_table_cs);
    for (size_t i = 0; i < X3T_WIN32_TLS_MAX_DTOR_SLOTS; ++i) {
        if (g_tls_slots[i].in_use != 0 && g_tls_slots[i].fls_idx == fls_idx) {
            slot_idx = i;
            /* Suppress destructor invocations during FlsFree() for POSIX parity */
            InterlockedExchange(&g_tls_slots[i].destroying, 1);
            break;
        }
    }
    LeaveCriticalSection(&g_tls_table_cs);

    BOOL ok = FlsFree(fls_idx);

    if (slot_idx < X3T_WIN32_TLS_MAX_DTOR_SLOTS) {
        EnterCriticalSection(&g_tls_table_cs);
        g_tls_slots[slot_idx].fls_idx = FLS_OUT_OF_INDEXES;
        g_tls_slots[slot_idx].dtor = NULL;
        InterlockedExchange(&g_tls_slots[slot_idx].destroying, 0);
        g_tls_slots[slot_idx].in_use = 0;
        LeaveCriticalSection(&g_tls_table_cs);
    }

    return ok != 0;
}

void* x3t_tls_get(x3t_tls_key_t key) {
    assert(key != X3T_TLS_INVALID_KEY && "key must not be invalid (contract violation)");
    return FlsGetValue((DWORD)key);
}

bool x3t_tls_set(x3t_tls_key_t key, const void* value) {
    assert(key != X3T_TLS_INVALID_KEY && "key must not be invalid (contract violation)");
    return FlsSetValue((DWORD)key, (PVOID)value) != 0;
}

/* ========================================================================= */
/* Synchronization Primitives (Win32)                                        */
/* ========================================================================= */

static_assert(sizeof(CRITICAL_SECTION) <= sizeof(x3t_mutex_t),
              "CRITICAL_SECTION size exceeds x3t_mutex_t opaque storage");
static_assert(alignof(CRITICAL_SECTION) <= alignof(x3t_mutex_t),
              "CRITICAL_SECTION alignment exceeds x3t_mutex_t opaque storage");
static_assert(sizeof(CONDITION_VARIABLE) <= sizeof(x3t_cond_t),
              "CONDITION_VARIABLE size exceeds x3t_cond_t opaque storage");
static_assert(alignof(CONDITION_VARIABLE) <= alignof(x3t_cond_t),
              "CONDITION_VARIABLE alignment exceeds x3t_cond_t opaque storage");

typedef struct X3T_MAY_ALIAS {
    CRITICAL_SECTION inner;
} x3t_native_mutex_box_t;

typedef struct X3T_MAY_ALIAS {
    CONDITION_VARIABLE inner;
} x3t_native_cond_box_t;

static inline CRITICAL_SECTION* x3t_as_native_mutex(x3t_mutex_t* m) {
    return &((x3t_native_mutex_box_t*)(void*)m->storage.bytes)->inner;
}

static inline CONDITION_VARIABLE* x3t_as_native_cond(x3t_cond_t* c) {
    return &((x3t_native_cond_box_t*)(void*)c->storage.bytes)->inner;
}

void x3t_mutex_init(x3t_mutex_t* m) {
    assert(m && "m must not be NULL (contract violation)");
    InitializeCriticalSection(x3t_as_native_mutex(m));
}

void x3t_mutex_lock(x3t_mutex_t* m) {
    assert(m && "m must not be NULL (contract violation)");
    EnterCriticalSection(x3t_as_native_mutex(m));
}

void x3t_mutex_unlock(x3t_mutex_t* m) {
    assert(m && "m must not be NULL (contract violation)");
    LeaveCriticalSection(x3t_as_native_mutex(m));
}

void x3t_mutex_destroy(x3t_mutex_t* m) {
    assert(m && "m must not be NULL (contract violation)");
    DeleteCriticalSection(x3t_as_native_mutex(m));
}

void x3t_cond_init(x3t_cond_t* c) {
    assert(c && "c must not be NULL (contract violation)");
    InitializeConditionVariable(x3t_as_native_cond(c));
}

void x3t_cond_wait(x3t_cond_t* c, x3t_mutex_t* m) {
    assert(c && "c must not be NULL (contract violation)");
    assert(m && "m must not be NULL (contract violation)");
    SleepConditionVariableCS(x3t_as_native_cond(c), x3t_as_native_mutex(m), INFINITE);
}

bool x3t_cond_timedwait(x3t_cond_t* c, x3t_mutex_t* m, uint32_t ms) {
    assert(c && "c must not be NULL (contract violation)");
    assert(m && "m must not be NULL (contract violation)");
    /* Clamp UINT32_MAX to INFINITE - 1 so a finite timeout never turns into INFINITE */
    DWORD wait_ms = (ms == INFINITE) ? (INFINITE - 1u) : (DWORD)ms;
    return SleepConditionVariableCS(x3t_as_native_cond(c), x3t_as_native_mutex(m), wait_ms) != 0;
}

void x3t_cond_signal(x3t_cond_t* c) {
    assert(c && "c must not be NULL (contract violation)");
    WakeConditionVariable(x3t_as_native_cond(c));
}

void x3t_cond_broadcast(x3t_cond_t* c) {
    assert(c && "c must not be NULL (contract violation)");
    WakeAllConditionVariable(x3t_as_native_cond(c));
}

void x3t_cond_destroy(x3t_cond_t* c) {
    assert(c && "c must not be NULL (contract violation)");
    (void)c;
}

#else
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>

#if defined(__linux__) || (defined(_POSIX_CLOCK_SELECTION) && (_POSIX_CLOCK_SELECTION > 0) && !defined(__APPLE__))
#  define X3T_COND_USE_MONOTONIC 1
#else
#  define X3T_COND_USE_MONOTONIC 0
#endif

/* ========================================================================= */
/* Monotonic Clock Time (POSIX)                                              */
/* ========================================================================= */

uint64_t x3t_time_us(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0)
        return 0;
    return ((uint64_t)ts.tv_sec * 1000000ULL) + ((uint64_t)ts.tv_nsec / 1000ULL);
}

uint64_t x3t_time_ms(void) {
    return x3t_time_us() / 1000ULL;
}

/* ========================================================================= */
/* Threads & Affinity (POSIX)                                                */
/* ========================================================================= */

struct x3t_thread {
    pthread_t handle;
    bool      joined;
    bool      detached;
};

static void* posix_thread_thunk(void* param) {
    x3t_thread_start_ctx_t* ctx = (x3t_thread_start_ctx_t*)param;
    assert(ctx && ctx->fn && "thread start context must be valid (contract violation)");
    x3t_thread_fn_t fn = ctx->fn;
    void* arg = ctx->arg;
    free(ctx);
    fn(arg);
    return NULL;
}

x3t_thread_t* x3t_thread_create(x3t_thread_fn_t fn, void* arg) {
    assert(fn && "fn must not be NULL (contract violation)");
    if (!fn)
        return NULL;

    x3t_thread_t* t = (x3t_thread_t*)malloc(sizeof(x3t_thread_t));
    if (!t)
        return NULL;

    x3t_thread_start_ctx_t* ctx = (x3t_thread_start_ctx_t*)malloc(sizeof(x3t_thread_start_ctx_t));
    if (!ctx) {
        free(t);
        return NULL;
    }

    ctx->fn = fn;
    ctx->arg = arg;
    t->joined = false;
    t->detached = false;
    if (pthread_create(&t->handle, NULL, posix_thread_thunk, ctx) != 0) {
        free(ctx);
        free(t);
        return NULL;
    }

    return t;
}

bool x3t_thread_set_affinity(x3t_thread_t* thread, uint32_t cpu_core_id) {
    assert(thread && "thread must not be NULL (contract violation)");
#if defined(__linux__)
    if (cpu_core_id >= CPU_SETSIZE)
        return false;
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(cpu_core_id, &cpuset);
    return pthread_setaffinity_np(thread->handle, sizeof(cpu_set_t), &cpuset) == 0;
#else
    (void)cpu_core_id;
    return false;
#endif
}

bool x3t_set_current_thread_affinity(uint32_t cpu_core_id) {
#if defined(__linux__)
    if (cpu_core_id >= CPU_SETSIZE)
        return false;
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(cpu_core_id, &cpuset);
    return pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset) == 0;
#else
    (void)cpu_core_id;
    return false;
#endif
}

bool x3t_thread_join(x3t_thread_t* thread) {
    assert(thread && "thread must not be NULL (contract violation)");
    if (thread->joined)
        return true;
    if (thread->detached)
        return false;
    if (pthread_join(thread->handle, NULL) == 0) {
        thread->joined = true;
        return true;
    }
    return false;
}

void x3t_thread_destroy(x3t_thread_t* thread) {
    if (!thread)
        return;
    if (!thread->joined && !thread->detached) {
        pthread_detach(thread->handle);
        thread->detached = true;
    }
    free(thread);
}

uint64_t x3t_thread_get_id(const x3t_thread_t* thread) {
    assert(thread && "thread must not be NULL (contract violation)");
    return (uint64_t)(uintptr_t)thread->handle;
}

uint64_t x3t_thread_get_current_id(void) {
    return (uint64_t)(uintptr_t)pthread_self();
}

uint32_t x3t_hardware_concurrency(void) {
#if defined(_SC_NPROCESSORS_ONLN)
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (uint32_t)n : 1;
#else
    return 1;
#endif
}

uint32_t x3t_get_processor_count(void) {
    return x3t_hardware_concurrency();
}

void x3t_thread_yield(void) {
    sched_yield();
}

void x3t_thread_sleep_ms(uint32_t ms) {
    struct timespec req;
    struct timespec rem;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)((ms % 1000u) * 1000000u);
    while (nanosleep(&req, &rem) == -1 && errno == EINTR)
        req = rem;
}

/* ========================================================================= */
/* Thread Local Storage (POSIX)                                              */
/* ========================================================================= */

bool x3t_tls_create(x3t_tls_key_t* out_key, x3t_tls_destructor_fn_t destructor) {
    assert(out_key && "out_key must not be NULL (contract violation)");
    if (!out_key)
        return false;
    pthread_key_t k;
    if (pthread_key_create(&k, destructor) != 0) {
        *out_key = X3T_TLS_INVALID_KEY;
        return false;
    }
    *out_key = (x3t_tls_key_t)k;
    return true;
}

bool x3t_tls_destroy(x3t_tls_key_t key) {
    assert(key != X3T_TLS_INVALID_KEY && "key must not be invalid (contract violation)");
    if (key == X3T_TLS_INVALID_KEY)
        return false;
    return pthread_key_delete((pthread_key_t)key) == 0;
}

void* x3t_tls_get(x3t_tls_key_t key) {
    assert(key != X3T_TLS_INVALID_KEY && "key must not be invalid (contract violation)");
    return pthread_getspecific((pthread_key_t)key);
}

bool x3t_tls_set(x3t_tls_key_t key, const void* value) {
    assert(key != X3T_TLS_INVALID_KEY && "key must not be invalid (contract violation)");
    return pthread_setspecific((pthread_key_t)key, value) == 0;
}

/* ========================================================================= */
/* Synchronization Primitives (POSIX)                                        */
/* ========================================================================= */

static_assert(sizeof(pthread_mutex_t) <= sizeof(x3t_mutex_t),
              "pthread_mutex_t size exceeds x3t_mutex_t opaque storage");
static_assert(alignof(pthread_mutex_t) <= alignof(x3t_mutex_t),
              "pthread_mutex_t alignment exceeds x3t_mutex_t opaque storage");
static_assert(sizeof(pthread_cond_t) <= sizeof(x3t_cond_t),
              "pthread_cond_t size exceeds x3t_cond_t opaque storage");
static_assert(alignof(pthread_cond_t) <= alignof(x3t_cond_t),
              "pthread_cond_t alignment exceeds x3t_cond_t opaque storage");

typedef struct X3T_MAY_ALIAS {
    pthread_mutex_t inner;
} x3t_native_mutex_box_t;

typedef struct X3T_MAY_ALIAS {
    pthread_cond_t inner;
} x3t_native_cond_box_t;

static inline pthread_mutex_t* x3t_as_native_mutex(x3t_mutex_t* m) {
    return &((x3t_native_mutex_box_t*)(void*)m->storage.bytes)->inner;
}

static inline pthread_cond_t* x3t_as_native_cond(x3t_cond_t* c) {
    return &((x3t_native_cond_box_t*)(void*)c->storage.bytes)->inner;
}

void x3t_mutex_init(x3t_mutex_t* m) {
    assert(m && "m must not be NULL (contract violation)");
    int rc = pthread_mutex_init(x3t_as_native_mutex(m), NULL);
    assert(rc == 0 && "pthread_mutex_init failed (contract violation)");
    (void)rc;
}

void x3t_mutex_lock(x3t_mutex_t* m) {
    assert(m && "m must not be NULL (contract violation)");
    int rc = pthread_mutex_lock(x3t_as_native_mutex(m));
    assert(rc == 0 && "pthread_mutex_lock failed (contract violation)");
    (void)rc;
}

void x3t_mutex_unlock(x3t_mutex_t* m) {
    assert(m && "m must not be NULL (contract violation)");
    int rc = pthread_mutex_unlock(x3t_as_native_mutex(m));
    assert(rc == 0 && "pthread_mutex_unlock failed (contract violation)");
    (void)rc;
}

void x3t_mutex_destroy(x3t_mutex_t* m) {
    assert(m && "m must not be NULL (contract violation)");
    int rc = pthread_mutex_destroy(x3t_as_native_mutex(m));
    assert(rc == 0 && "pthread_mutex_destroy failed (contract violation)");
    (void)rc;
}

void x3t_cond_init(x3t_cond_t* c) {
    assert(c && "c must not be NULL (contract violation)");
#if X3T_COND_USE_MONOTONIC
    pthread_condattr_t attr;
    int rc_attr = pthread_condattr_init(&attr);
    assert(rc_attr == 0 && "pthread_condattr_init failed (contract violation)");
    if (rc_attr == 0) {
        int rc_clk = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
        assert(rc_clk == 0 && "pthread_condattr_setclock failed (contract violation)");
        (void)rc_clk;
        int rc = pthread_cond_init(x3t_as_native_cond(c), &attr);
        assert(rc == 0 && "pthread_cond_init failed (contract violation)");
        (void)rc;
        pthread_condattr_destroy(&attr);
        return;
    }
#endif
    int rc = pthread_cond_init(x3t_as_native_cond(c), NULL);
    assert(rc == 0 && "pthread_cond_init failed (contract violation)");
    (void)rc;
}

void x3t_cond_wait(x3t_cond_t* c, x3t_mutex_t* m) {
    assert(c && "c must not be NULL (contract violation)");
    assert(m && "m must not be NULL (contract violation)");
    int rc = pthread_cond_wait(x3t_as_native_cond(c), x3t_as_native_mutex(m));
    assert(rc == 0 && "pthread_cond_wait failed (contract violation)");
    (void)rc;
}

bool x3t_cond_timedwait(x3t_cond_t* c, x3t_mutex_t* m, uint32_t ms) {
    assert(c && "c must not be NULL (contract violation)");
    assert(m && "m must not be NULL (contract violation)");
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
#if X3T_COND_USE_MONOTONIC
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return false;
#else
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
        return false;
#endif
    uint64_t add_sec = (uint64_t)(ms / 1000u);
    long add_nsec = (long)((ms % 1000u) * 1000000u);
    long total_nsec = ts.tv_nsec + add_nsec;
    if (total_nsec >= 1000000000L) {
        add_sec += 1u;
        total_nsec -= 1000000000L;
    }
    /* Clamp tv_sec safely to prevent signed time_t overflow on 32-bit platforms */
    uint64_t max_sec = (sizeof(time_t) >= 8)
        ? (uint64_t)INT64_MAX
        : (uint64_t)INT32_MAX;
    uint64_t cur_sec = (ts.tv_sec > 0) ? (uint64_t)ts.tv_sec : 0u;
    if (cur_sec >= max_sec || add_sec > max_sec - cur_sec)
        ts.tv_sec = (time_t)max_sec;
    else
        ts.tv_sec = (time_t)(cur_sec + add_sec);
    ts.tv_nsec = total_nsec;

    int rc = pthread_cond_timedwait(x3t_as_native_cond(c), x3t_as_native_mutex(m), &ts);
    assert((rc == 0 || rc == ETIMEDOUT) && "pthread_cond_timedwait failed (contract violation)");
    return rc == 0;
}

void x3t_cond_signal(x3t_cond_t* c) {
    assert(c && "c must not be NULL (contract violation)");
    int rc = pthread_cond_signal(x3t_as_native_cond(c));
    assert(rc == 0 && "pthread_cond_signal failed (contract violation)");
    (void)rc;
}

void x3t_cond_broadcast(x3t_cond_t* c) {
    assert(c && "c must not be NULL (contract violation)");
    int rc = pthread_cond_broadcast(x3t_as_native_cond(c));
    assert(rc == 0 && "pthread_cond_broadcast failed (contract violation)");
    (void)rc;
}

void x3t_cond_destroy(x3t_cond_t* c) {
    assert(c && "c must not be NULL (contract violation)");
    int rc = pthread_cond_destroy(x3t_as_native_cond(c));
    assert(rc == 0 && "pthread_cond_destroy failed (contract violation)");
    (void)rc;
}

#endif
