// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0
#include "service/keyguard.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __ANDROID__
#include "service/binder.h"
#include <poll.h>
#include <sys/system_properties.h>

struct asteriskd_keyguard_monitor {
    AIBinder *window, *listener;
    AIBinder_DeathRecipient *death;
    int ids[3];
    bool registered, priming, dead;
    asteriskd_keyguard_changed changed;
    void *context;
};
static struct asteriskd_keyguard_monitor *active_monitor;

static int keyguard_resolve_ids(int ids[3]) {
    static const char stub[] = "Landroid/view/IWindowManager$Stub;";
    struct asteriskd_binder_method methods[] = {
        {stub, "TRANSACTION_isKeyguardLocked", 0},
        {stub, "TRANSACTION_addKeyguardLockedStateListener", 0},
        {stub, "TRANSACTION_removeKeyguardLockedStateListener", 0},
    };
    if (asteriskd_binder_resolve(methods, 3)) return -1;
    for (size_t i = 0; i < 3; ++i) ids[i] = methods[i].id;
    return 0;
}

static void window_binder_died(void *cookie) {
    if (active_monitor == cookie) active_monitor->dead = true;
}
static binder_status_t listener_on_transact(
    AIBinder *binder, transaction_code_t code, const AParcel *in, AParcel *out) {
    (void)out;
    if (code != FIRST_CALL_TRANSACTION) return STATUS_UNKNOWN_TRANSACTION;
    bool locked;
    binder_status_t result = asteriskd_binder_read_bool(in, &locked);
    struct asteriskd_keyguard_monitor *monitor = asteriskd_binder_data(binder);
    if (result == STATUS_OK && active_monitor == monitor && monitor->registered &&
        !monitor->priming)
        monitor->changed(monitor->context, locked, false);
    return result;
}

int asteriskd_keyguard_open(struct asteriskd_keyguard_monitor **out,
    asteriskd_keyguard_changed on_change, void *context, char *error, size_t size) {
    *out = NULL;
    char sdk[PROP_VALUE_MAX] = {0};
    __system_property_get("ro.build.version.sdk", sdk);
    if (atoi(sdk) < 33) {
        snprintf(error, size, "lock screen control requires Android 13 or later");
        return -1;
    }
    if (active_monitor || !asteriskd_binder_init()) {
        snprintf(error, size, "native lock screen Binder APIs unavailable");
        return -1;
    }
    struct asteriskd_keyguard_monitor *monitor = calloc(1, sizeof(*monitor));
    if (!monitor) return -1;
    monitor->priming = true;
    monitor->changed = on_change;
    monitor->context = context;
    const char *reason = "system lock screen transaction constants unavailable";
    if (keyguard_resolve_ids(monitor->ids)) goto fail;
    reason = "native lock screen Binder initialization failed";
    monitor->window = asteriskd_binder_service("window", "android.view.IWindowManager");
    monitor->listener = asteriskd_binder_listener(
        "com.android.internal.policy.IKeyguardLockedStateListener", listener_on_transact, monitor);
    if (!monitor->window || !monitor->listener) goto fail;
    active_monitor = monitor;
    monitor->death = asteriskd_binder_watch(monitor->window, window_binder_died, monitor);
    if (!monitor->death) goto fail;
    reason = "lock screen listener registration denied or unsupported";
    if (!asteriskd_binder_call(monitor->window, monitor->ids[1], monitor->listener, NULL))
        goto fail;
    monitor->registered = true;
    bool locked;
    // Drain registration-time notifications before establishing the baseline.
    // The synchronous query can itself dispatch Binder callbacks while priming.
    struct pollfd pending = {asteriskd_binder_fd(), POLLIN, 0};
    if ((poll(&pending, 1, 0) > 0 && asteriskd_binder_dispatch() != 0) ||
        !asteriskd_binder_call(monitor->window, monitor->ids[0], NULL, &locked) || monitor->dead)
        goto fail;
    monitor->changed(monitor->context, locked, true);
    monitor->priming = false;
    *out = monitor;
    return 0;
fail:
    snprintf(error, size, "%s", reason);
    asteriskd_keyguard_close(monitor);
    return -1;
}
bool asteriskd_keyguard_dead(const struct asteriskd_keyguard_monitor *monitor) {
    return monitor && monitor->dead;
}
void asteriskd_keyguard_close(struct asteriskd_keyguard_monitor *monitor) {
    if (!monitor) return;
    if (monitor->registered && !monitor->dead)
        (void)asteriskd_binder_call(monitor->window, monitor->ids[2], monitor->listener, NULL);
    monitor->registered = false;
    if (active_monitor == monitor) active_monitor = NULL;
    asteriskd_binder_release(monitor->window, monitor->death, monitor);
    asteriskd_binder_release(monitor->listener, NULL, NULL);
    free(monitor);
}
#else
int asteriskd_keyguard_open(struct asteriskd_keyguard_monitor **out,
    asteriskd_keyguard_changed on_change, void *context, char *error, size_t size) {
    (void)on_change;
    (void)context;
    *out = NULL;
    snprintf(error, size, "lock screen control requires Android 13 or later");
    return -1;
}
bool asteriskd_keyguard_dead(const struct asteriskd_keyguard_monitor *monitor) {
    (void)monitor;
    return false;
}
void asteriskd_keyguard_close(struct asteriskd_keyguard_monitor *monitor) {
    (void)monitor;
}
#endif
