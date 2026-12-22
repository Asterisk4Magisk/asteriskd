// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0
#ifndef ASTERISKD_SERVICE_BINDER_H
#define ASTERISKD_SERVICE_BINDER_H
#include <stdbool.h>
#include <stddef.h>

struct asteriskd_binder_method {
    const char *stub, *name;
    int id;
};
int asteriskd_binder_resolve(struct asteriskd_binder_method *, size_t);
int asteriskd_binder_fd(void);
int asteriskd_binder_dispatch(void);
#ifdef __ANDROID__
#include <android/binder_ibinder.h>
#include <android/binder_parcel.h>
#include <android/binder_status.h>
bool asteriskd_binder_init(void);
AIBinder *asteriskd_binder_service(const char *, const char *);
AIBinder *asteriskd_binder_listener(const char *, AIBinder_Class_onTransact, void *);
void *asteriskd_binder_data(AIBinder *);
binder_status_t asteriskd_binder_read_bool(const AParcel *, bool *);
AIBinder_DeathRecipient *asteriskd_binder_watch(AIBinder *, void (*)(void *), void *);
void asteriskd_binder_release(AIBinder *, AIBinder_DeathRecipient *, void *);
bool asteriskd_binder_call(AIBinder *, int, AIBinder *, bool *);
#endif
#endif
