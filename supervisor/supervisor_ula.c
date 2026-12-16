// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

/*
 * IPv6 decoy (documentation-range address) for bpf2socks.
 *
 * bpf2socks rewrites IPv6 destinations at connect() time, so the kernel never
 * needs real IPv6 connectivity. Android, however, only advertises IPv6 to
 * applications (AI_ADDRCONFIG, Chromium, ...) when the network has a global
 * address and a default route. On an IPv4-only network applications therefore
 * never call connect() on an IPv6 address and the bridge is never reached.
 *
 * For every data interface that has IPv4 but no real IPv6 address, this adds a
 * /128 documentation-range address and a default route with a very high metric to the
 * interface's netd routing table. Real IPv6 later appearing on the interface
 * removes the decoy again. Decoys are recognised by their prefix, so cleanup
 * needs no state and also removes leftovers of a crashed earlier run.
 */

#include "supervisor/supervisor.h"

#if defined(__linux__) || defined(__ANDROID__)

/*
 * 2001:db8:a57e:7269::<ifindex>/128 from the documentation range (RFC 3849): it is
 * a global-scope address that is never routed on the Internet, unlike ULA, which
 * some address selection and connectivity checks treat as not-global.
 */
static const unsigned char ula_decoy_prefix[12U] = {
    0x20U, 0x01U, 0x0dU, 0xb8U, 0xa5U, 0x7eU, 0x72U, 0x69U, 0U, 0U, 0U, 0U,
};

#define ULA_NETD_TABLE_OFFSET 1000U
#define ULA_DECOY_METRIC 9999U

struct ula_interface {
    char name[ASTERISKD_MAX_INTERFACE_NAME];
    uint32_t index;
    bool up;
    bool has_ipv4;
    bool has_real_ipv6;
    bool has_decoy;
};

static void ula_decoy_address(uint32_t interface_index, unsigned char address[16U]) {
    memcpy(address, ula_decoy_prefix, sizeof(ula_decoy_prefix));
    address[12U] = (unsigned char)(interface_index >> 24U);
    address[13U] = (unsigned char)(interface_index >> 16U);
    address[14U] = (unsigned char)(interface_index >> 8U);
    address[15U] = (unsigned char)interface_index;
}

static bool ula_interface_eligible(
    const struct asteriskd_config *config, const char *name) {
    if (strcmp(name, "lo") == 0) return false;
    for (size_t index = 0U; index < config->ignored_interface_count; ++index) {
        if (asteriskd_interface_matches_selector(name, config->ignored_interfaces[index])) {
            return false;
        }
    }
    for (size_t index = 0U; index < config->virtual_interface_count; ++index) {
        if (strcmp(name, config->virtual_interfaces[index]) == 0) return false;
    }
    for (size_t index = 0U; index < config->hotspot_interface_count; ++index) {
        if (asteriskd_interface_matches_selector(name, config->hotspot_interfaces[index])) {
            return false;
        }
    }
    return true;
}

static struct ula_interface *ula_interface_slot(
    struct ula_interface *interfaces, size_t *count, const char *name) {
    for (size_t index = 0U; index < *count; ++index) {
        if (strcmp(interfaces[index].name, name) == 0) return &interfaces[index];
    }
    if (*count == ASTERISKD_MAX_INTERFACES) return NULL;
    struct ula_interface *slot = &interfaces[(*count)++];
    memset(slot, 0, sizeof(*slot));
    (void)snprintf(slot->name, sizeof(slot->name), "%s", name);
    slot->index = if_nametoindex(name);
    return slot;
}

/* Collects per-interface state; returns the interface count or -1. */
static int ula_collect(
    const struct asteriskd_config *config, struct ula_interface *interfaces) {
    struct ifaddrs *addresses = NULL;
    if (getifaddrs(&addresses) != 0) return -1;
    size_t count = 0U;
    for (const struct ifaddrs *entry = addresses; entry != NULL; entry = entry->ifa_next) {
        if (entry->ifa_addr == NULL || entry->ifa_name == NULL) continue;
        int family = entry->ifa_addr->sa_family;
        if (family != AF_INET && family != AF_INET6) continue;
        char name[ASTERISKD_MAX_INTERFACE_NAME];
        if (!asteriskd_interface_base_name(entry->ifa_name, name)) continue;
        struct ula_interface *slot = ula_interface_slot(interfaces, &count, name);
        if (slot == NULL || slot->index == 0U) continue;
        if ((entry->ifa_flags & IFF_LOOPBACK) == 0U && (entry->ifa_flags & IFF_UP) != 0U &&
            (entry->ifa_flags & IFF_RUNNING) != 0U) slot->up = true;
        if (family == AF_INET) {
            const unsigned char *raw = (const unsigned char *)
                &((const struct sockaddr_in *)entry->ifa_addr)->sin_addr;
            // Global IPv4 only: not 127/8 and not link-local 169.254/16.
            if (raw[0] != 127U && !(raw[0] == 169U && raw[1] == 254U)) slot->has_ipv4 = true;
            continue;
        }
        const unsigned char *raw = ((const struct sockaddr_in6 *)entry->ifa_addr)->sin6_addr.s6_addr;
        if (memcmp(raw, ula_decoy_prefix, sizeof(ula_decoy_prefix)) == 0) {
            slot->has_decoy = true;
        } else if (!(raw[0] == 0xfeU && (raw[1] & 0xc0U) == 0x80U) &&
            !IN6_IS_ADDR_LOOPBACK((const struct in6_addr *)raw) &&
            !IN6_IS_ADDR_UNSPECIFIED((const struct in6_addr *)raw)) {
            slot->has_real_ipv6 = true;
        }
    }
    freeifaddrs(addresses);
    for (size_t index = 0U; index < count; ++index) {
        if (!ula_interface_eligible(config, interfaces[index].name)) {
            interfaces[index].up = false;
            interfaces[index].has_ipv4 = false;
        }
    }
    return (int)count;
}

static void ula_log(struct asteriskd_system_supervisor *system,
    enum asteriskd_log_level level, const char *action, const char *name, int result) {
    char message[160U];
    int written = result == 0
        ? snprintf(message, sizeof(message), "IPv6 decoy %s: interface=%s", action, name)
        : snprintf(message, sizeof(message), "IPv6 decoy %s failed: interface=%s error=%d",
            action, name, result);
    if (written > 0 && (size_t)written < sizeof(message)) {
        (void)asteriskd_log_line(&system->logger, level, ASTERISKD_COMPONENT_NETWORK,
            ASTERISKD_LOG_EVENT_DIAGNOSTIC, message);
    }
}

static void ula_remove(struct asteriskd_system_supervisor *system,
    const struct ula_interface *iface) {
    unsigned char address[16U];
    ula_decoy_address(iface->index, address);
    // A missing route or address (ESRCH/ENOENT/EADDRNOTAVAIL) is already the wanted state.
    (void)asteriskd_supervisor_rtnl_decoy_route(
        iface->index, ULA_NETD_TABLE_OFFSET + iface->index, ULA_DECOY_METRIC, false);
    int result = asteriskd_supervisor_rtnl_decoy_address(iface->index, address, false);
    if (result == 0) ula_log(system, ASTERISKD_LOG_LEVEL_INFO, "removed", iface->name, 0);
    else if (result != ESRCH && result != ENOENT && result != EADDRNOTAVAIL) {
        ula_log(system, ASTERISKD_LOG_LEVEL_WARNING, "remove", iface->name, result);
    }
}

static void ula_ensure(struct asteriskd_system_supervisor *system,
    const struct ula_interface *iface) {
    unsigned char address[16U];
    ula_decoy_address(iface->index, address);
    int result = 0;
    if (!iface->has_decoy) {
        result = asteriskd_supervisor_rtnl_decoy_address(iface->index, address, true);
        if (result != 0) {
            ula_log(system, ASTERISKD_LOG_LEVEL_WARNING, "address", iface->name, result);
            return;
        }
    }
    // netd flushes an interface's table when the network reconnects, so the
    // route is replaced on every pass; an unchanged route is a no-op.
    result = asteriskd_supervisor_rtnl_decoy_route(
        iface->index, ULA_NETD_TABLE_OFFSET + iface->index, ULA_DECOY_METRIC, true);
    if (result != 0) {
        ula_log(system, ASTERISKD_LOG_LEVEL_WARNING, "route", iface->name, result);
    } else if (!iface->has_decoy) {
        ula_log(system, ASTERISKD_LOG_LEVEL_INFO, "added", iface->name, 0);
    }
}

static void ula_apply(struct asteriskd_system_supervisor *system, bool cleanup_only) {
    const struct asteriskd_config *config = &system->loaded_config.config;
    struct ula_interface interfaces[ASTERISKD_MAX_INTERFACES];
    int count = ula_collect(config, interfaces);
    if (count < 0) return;
    for (int index = 0; index < count; ++index) {
        const struct ula_interface *iface = &interfaces[index];
        if (iface->index == 0U) continue;
        bool wanted = !cleanup_only && iface->up && iface->has_ipv4 && !iface->has_real_ipv6;
        if (wanted) ula_ensure(system, iface);
        else if (iface->has_decoy) ula_remove(system, iface);
    }
}

void asteriskd_supervisor_ula_sync(struct asteriskd_system_supervisor *system) {
    const struct asteriskd_config *config = &system->loaded_config.config;
    if (!config->enable_ipv6_ula || !config->enable_ipv6 ||
        config->mode != ASTERISKD_MODE_BPF2SOCKS) return;
    ula_apply(system, false);
}

void asteriskd_supervisor_ula_cleanup(struct asteriskd_system_supervisor *system) {
    ula_apply(system, true);
}

#endif
