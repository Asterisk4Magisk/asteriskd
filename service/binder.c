// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0
#include "service/binder.h"
#ifdef __ANDROID__
#include <dlfcn.h>

// Load every symbol lazily: the daemon must still run on pre-29 Android where
// libbinder_ndk does not exist. Platform polling APIs are not public NDK APIs.
// clang-format off
#define BINDER_APIS(X) \
    X(AIBinder_Class_define) \
    X(AIBinder_associateClass) \
    X(AIBinder_new) \
    X(AIBinder_getUserData) \
    X(AIBinder_decStrong) \
    X(AIBinder_prepareTransaction) \
    X(AIBinder_transact) \
    X(AParcel_writeStrongBinder) \
    X(AParcel_readStatusHeader) \
    X(AParcel_readBool) \
    X(AParcel_delete) \
    X(AStatus_isOk) \
    X(AStatus_delete) \
    X(AIBinder_DeathRecipient_new) \
    X(AIBinder_DeathRecipient_delete) \
    X(AIBinder_linkToDeath) \
    X(AIBinder_unlinkToDeath)
// clang-format on
static AIBinder_Class *(*api_AIBinder_Class_define)(
    const char *, AIBinder_Class_onCreate, AIBinder_Class_onDestroy, AIBinder_Class_onTransact);
static bool (*api_AIBinder_associateClass)(AIBinder *, const AIBinder_Class *);
static AIBinder *(*api_AIBinder_new)(const AIBinder_Class *, void *);
static void *(*api_AIBinder_getUserData)(AIBinder *);
static void (*api_AIBinder_decStrong)(AIBinder *);
static binder_status_t (*api_AIBinder_prepareTransaction)(AIBinder *, AParcel **);
static binder_status_t (*api_AIBinder_transact)(
    AIBinder *, transaction_code_t, AParcel **, AParcel **, binder_flags_t);
static binder_status_t (*api_AParcel_writeStrongBinder)(AParcel *, AIBinder *);
static binder_status_t (*api_AParcel_readStatusHeader)(const AParcel *, AStatus **);
static binder_status_t (*api_AParcel_readBool)(const AParcel *, bool *);
static void (*api_AParcel_delete)(AParcel *);
static bool (*api_AStatus_isOk)(const AStatus *);
static void (*api_AStatus_delete)(AStatus *);
static AIBinder_DeathRecipient *(*api_AIBinder_DeathRecipient_new)(void (*)(void *));
static void (*api_AIBinder_DeathRecipient_delete)(AIBinder_DeathRecipient *);
static binder_status_t (*api_AIBinder_linkToDeath)(AIBinder *, AIBinder_DeathRecipient *, void *);
static binder_status_t (*api_AIBinder_unlinkToDeath)(AIBinder *, AIBinder_DeathRecipient *, void *);
static AIBinder *(*api_check_service)(const char *);
static bool (*api_set_max_threads)(uint32_t);
static binder_status_t (*api_setup_polling)(int *);
static binder_status_t (*api_handle_polled_commands)(void);
static void *binder_library;
static int binder_fd = -1;

static void *binder_on_create(void *data) {
    return data;
}
static void binder_on_destroy(void *data) {
    (void)data;
}
static binder_status_t service_on_transact(
    AIBinder *binder, transaction_code_t code, const AParcel *in, AParcel *out) {
    (void)binder;
    (void)code;
    (void)in;
    (void)out;
    return STATUS_UNKNOWN_TRANSACTION;
}
static bool load_binder(void) {
    if (!binder_library) binder_library = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (!binder_library) return false;
#define LOAD(name)                                                                                 \
    api_##name = (__typeof__(api_##name))dlsym(binder_library, #name);                             \
    if (!api_##name) return false;
    BINDER_APIS(LOAD)
#undef LOAD
    api_check_service = (void *)dlsym(binder_library, "AServiceManager_checkService");
    api_set_max_threads =
        (void *)dlsym(binder_library, "ABinderProcess_setThreadPoolMaxThreadCount");
    api_setup_polling = (void *)dlsym(binder_library, "ABinderProcess_setupPolling");
    api_handle_polled_commands =
        (void *)dlsym(binder_library, "ABinderProcess_handlePolledCommands");
    return api_check_service && api_set_max_threads && api_setup_polling &&
        api_handle_polled_commands;
}
// Binder polling and its fd belong to the process, shared by all listeners.
bool asteriskd_binder_init(void) {
    if (binder_fd >= 0) return true;
    if (!load_binder() || !api_set_max_threads(0)) return false;
    int fd = -1;
    if (api_setup_polling(&fd) != STATUS_OK || fd < 0) return false;
    binder_fd = fd;
    return true;
}
int asteriskd_binder_fd(void) {
    return binder_fd;
}
int asteriskd_binder_dispatch(void) {
    return binder_fd >= 0 && api_handle_polled_commands() == STATUS_OK ? 0 : -1;
}
AIBinder *asteriskd_binder_service(const char *name, const char *descriptor) {
    AIBinder *service = api_check_service(name);
    if (!service) return NULL;
    AIBinder_Class *cls = api_AIBinder_Class_define(
        descriptor, binder_on_create, binder_on_destroy, service_on_transact);
    if (cls && api_AIBinder_associateClass(service, cls)) return service;
    api_AIBinder_decStrong(service);
    return NULL;
}
AIBinder *asteriskd_binder_listener(
    const char *descriptor, AIBinder_Class_onTransact callback, void *data) {
    AIBinder_Class *cls =
        api_AIBinder_Class_define(descriptor, binder_on_create, binder_on_destroy, callback);
    return cls ? api_AIBinder_new(cls, data) : NULL;
}
void *asteriskd_binder_data(AIBinder *binder) {
    return api_AIBinder_getUserData(binder);
}
binder_status_t asteriskd_binder_read_bool(const AParcel *parcel, bool *value) {
    return api_AParcel_readBool(parcel, value);
}
AIBinder_DeathRecipient *asteriskd_binder_watch(
    AIBinder *service, void (*callback)(void *), void *cookie) {
    AIBinder_DeathRecipient *death = api_AIBinder_DeathRecipient_new(callback);
    if (!death) return NULL;
    if (api_AIBinder_linkToDeath(service, death, cookie) == STATUS_OK) return death;
    api_AIBinder_DeathRecipient_delete(death);
    return NULL;
}
void asteriskd_binder_release(AIBinder *binder, AIBinder_DeathRecipient *death, void *cookie) {
    if (death) {
        (void)api_AIBinder_unlinkToDeath(binder, death, cookie);
        api_AIBinder_DeathRecipient_delete(death);
    }
    if (binder) api_AIBinder_decStrong(binder);
}
bool asteriskd_binder_call(AIBinder *service, int code, AIBinder *listener, bool *value) {
    AParcel *in = NULL, *out = NULL;
    AStatus *status = NULL;
    binder_status_t result = api_AIBinder_prepareTransaction(service, &in);
    if (result == STATUS_OK && listener) result = api_AParcel_writeStrongBinder(in, listener);
    if (result == STATUS_OK) result = api_AIBinder_transact(service, code, &in, &out, 0);
    if (result == STATUS_OK) result = api_AParcel_readStatusHeader(out, &status);
    bool ok = result == STATUS_OK && status && api_AStatus_isOk(status);
    if (ok && value) ok = api_AParcel_readBool(out, value) == STATUS_OK;
    if (status) api_AStatus_delete(status);
    if (in) api_AParcel_delete(in);
    if (out) api_AParcel_delete(out);
    return ok;
}

#else
int asteriskd_binder_fd(void) {
    return -1;
}
int asteriskd_binder_dispatch(void) {
    return -1;
}
#endif
