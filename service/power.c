// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0
#include "service/power.h"
#include "service/binder.h"
#include <stdlib.h>

#ifdef __ANDROID__
#include <sys/system_properties.h>

struct asteriskd_power_monitor {
    AIBinder *power, *policy, *listener;
    AIBinder_DeathRecipient *power_death, *policy_death;
    int query, remove, changed;
    bool registered, dirty, dead;
};
static struct asteriskd_power_monitor *active_power;

static void power_died(void *cookie) {
    if (active_power == cookie) active_power->dead = true;
}

// Policy changes are hints only. Never infer Doze from a UID's block reasons.
static binder_status_t policy_event(
    AIBinder *binder, transaction_code_t code, const AParcel *in, AParcel *out) {
    (void)in;
    (void)out;
    struct asteriskd_power_monitor *monitor = asteriskd_binder_data(binder);
    if (active_power == monitor && code == (transaction_code_t)monitor->changed)
        monitor->dirty = true;
    return STATUS_OK;
}

struct asteriskd_power_monitor *asteriskd_power_open(void) {
    char sdk[PROP_VALUE_MAX] = {0};
    __system_property_get("ro.build.version.sdk", sdk);
    if (atoi(sdk) < 33 || active_power || !asteriskd_binder_init()) return NULL;
    struct asteriskd_binder_method methods[] = {
        {"Landroid/os/IPowerManager$Stub;", "TRANSACTION_isDeviceIdleMode", 0},
        {"Landroid/net/INetworkPolicyManager$Stub;", "TRANSACTION_registerListener", 0},
        {"Landroid/net/INetworkPolicyManager$Stub;", "TRANSACTION_unregisterListener", 0},
        {"Landroid/net/INetworkPolicyListener$Stub;", "TRANSACTION_onBlockedReasonChanged", 0},
    };
    if (asteriskd_binder_resolve(methods, 4)) return NULL;
    struct asteriskd_power_monitor *monitor = calloc(1, sizeof(*monitor));
    if (!monitor) return NULL;
    active_power = monitor;
    monitor->query = methods[0].id;
    monitor->remove = methods[2].id;
    monitor->changed = methods[3].id;
    monitor->power = asteriskd_binder_service("power", "android.os.IPowerManager");
    monitor->policy = asteriskd_binder_service("netpolicy", "android.net.INetworkPolicyManager");
    monitor->listener =
        asteriskd_binder_listener("android.net.INetworkPolicyListener", policy_event, monitor);
    if (!monitor->power || !monitor->policy || !monitor->listener) goto fail;
    monitor->power_death = asteriskd_binder_watch(monitor->power, power_died, monitor);
    monitor->policy_death = asteriskd_binder_watch(monitor->policy, power_died, monitor);
    if (!monitor->power_death || !monitor->policy_death ||
        !asteriskd_binder_call(monitor->policy, methods[1].id, monitor->listener, NULL))
        goto fail;
    monitor->registered = true;
    return monitor;
fail:
    asteriskd_power_close(monitor);
    return NULL;
}

void asteriskd_power_close(struct asteriskd_power_monitor *monitor) {
    if (!monitor) return;
    active_power = NULL;
    if (monitor->registered && !monitor->dead)
        (void)asteriskd_binder_call(monitor->policy, monitor->remove, monitor->listener, NULL);
    asteriskd_binder_release(monitor->policy, monitor->policy_death, monitor);
    asteriskd_binder_release(monitor->power, monitor->power_death, monitor);
    asteriskd_binder_release(monitor->listener, NULL, NULL);
    free(monitor);
}

bool asteriskd_power_changed(struct asteriskd_power_monitor *monitor) {
    bool dirty = monitor->dirty;
    monitor->dirty = false;
    return dirty;
}
bool asteriskd_power_dead(const struct asteriskd_power_monitor *monitor) {
    return monitor && monitor->dead;
}
bool asteriskd_power_idle(struct asteriskd_power_monitor *monitor, bool *idle) {
    return !monitor->dead && asteriskd_binder_call(monitor->power, monitor->query, NULL, idle) &&
        !monitor->dead;
}
#else
struct asteriskd_power_monitor *asteriskd_power_open(void) {
    return NULL;
}
void asteriskd_power_close(struct asteriskd_power_monitor *monitor) {
    (void)monitor;
}
bool asteriskd_power_changed(struct asteriskd_power_monitor *monitor) {
    (void)monitor;
    return false;
}
bool asteriskd_power_dead(const struct asteriskd_power_monitor *monitor) {
    (void)monitor;
    return false;
}
bool asteriskd_power_idle(struct asteriskd_power_monitor *monitor, bool *idle) {
    (void)monitor;
    (void)idle;
    return false;
}
#endif
