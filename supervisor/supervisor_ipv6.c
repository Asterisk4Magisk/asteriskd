// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "supervisor/supervisor.h"
#include "core/policy.h"

#if defined(__linux__) || defined(__ANDROID__)

#include "network/netd.h"
#include "supervisor/rtnl.h"

/* Only local, eligible UIDs may reach the synthetic source, after normal
 * netd routing. Never install a default route in a shared network table. */
#define FALLBACK_BUDGET_MS 1500
#define FALLBACK_METRIC 9999U
#define FALLBACK_MASK (ASTERISKD_NETD_FWMARK_NET_ID | ASTERISKD_MARK_MASK)

static const unsigned char destination[16] = {0x20}; // 2000::/3

static struct in6_addr fallback_source(uint32_t index) {
    struct in6_addr source;
    asteriskd_ipv6_source(index, source.s6_addr);
    return source;
}

struct fallback_rule {
    struct fib_rule_uid_range uid;
    uint32_t mark;
};

struct fallback_snapshot {
    struct asteriskd_network_runtime *network;
    struct fallback_rule *rules;
    size_t count, capacity;
    bool rule_conflict, missing_uid, unsorted;
    uint32_t uplink, net_id;
    bool ipv4, native_ipv6;
    uint32_t addresses[ASTERISKD_MAX_ADDRESSES];
    size_t address_count, ipv6_count;
    uint32_t route;
    bool route_conflict, native_route, missing_source;
};

static int rule_compare(const void *left, const void *right) {
    const struct fallback_rule *a = left, *b = right;
    if (a->uid.start != b->uid.start) return a->uid.start < b->uid.start ? -1 : 1;
    if (a->uid.end != b->uid.end) return a->uid.end < b->uid.end ? -1 : 1;
    // Delete the nonzero mark first. Some kernels treat a zero mark as a
    // wildcard on RTM_DELRULE even with an explicit mask.
    return (a->mark < b->mark) - (a->mark > b->mark);
}

/* Config parsing guarantees sorted, distinct UIDs in [0, INT32_MAX].
 * Merge the lists once. Forced bypass takes precedence even over system UIDs. */
static struct fallback_rule *policy_rules(
    const struct asteriskd_config *config, uint32_t net_id, size_t *count) {
    bool allow = config->app_policy_mode == ASTERISKD_APP_POLICY_WHITELIST;
    size_t n = config->app_policy_mode == ASTERISKD_APP_POLICY_GLOBAL ? 0U : config->uid_count;
    size_t b = config->bypass_uid_count;
    struct fallback_rule *rules = calloc(2U * (n + b + 3U), sizeof(*rules));
    if (!rules) return NULL;
    *count = 0U;
    uint32_t start = 0U;
    struct asteriskd_uid_cursor cursor = {.include_bypass = !allow};
    for (;;) {
        uint32_t uid = UINT32_MAX;
        if (!asteriskd_uid_next(config, &cursor, &uid) && allow) break;
        uint32_t first = allow ? uid : start;
        uint32_t last = allow ? uid : uid == UINT32_MAX ? INT32_MAX : uid - 1U;
        if (allow && *count && rules[*count - 1U].uid.end + 1U == uid) {
            rules[*count - 2U].uid.end = rules[*count - 1U].uid.end = uid;
        } else if (allow || (start < uid && start <= INT32_MAX)) {
            // Only unbound sockets or sockets bound to this network, never a different netId.
            rules[(*count)++] = (struct fallback_rule){{first, last}, net_id};
            rules[(*count)++] = (struct fallback_rule){{first, last}, 0U};
        }
        if (uid == UINT32_MAX) break;
        start = uid + 1U;
    }
    return rules;
}

static int change_rule(struct rtnl_socket sock, const struct fallback_rule *rule, bool add) {
    struct rtnl_request request = {0};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(struct fib_rule_hdr));
    request.header.nlmsg_type = add ? RTM_NEWRULE : RTM_DELRULE;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
        (add ? NLM_F_CREATE | NLM_F_EXCL : 0);
    request.body.rule.family = AF_INET6;
    request.body.rule.action = FR_ACT_TO_TBL;
    if (rtnl_attribute_u32(&request, FRA_TABLE, ASTERISKD_IPV6_FALLBACK_TABLE) ||
        rtnl_attribute_u32(&request, FRA_PRIORITY, ASTERISKD_IPV6_FALLBACK_PRIORITY) ||
        rtnl_attribute_add(&request, FRA_IIFNAME, "lo", sizeof("lo")) ||
        rtnl_attribute_u32(&request, FRA_FWMARK, rule->mark) ||
        rtnl_attribute_u32(&request, FRA_FWMASK, FALLBACK_MASK) ||
        rtnl_attribute_add(&request, FRA_UID_RANGE, &rule->uid, sizeof(rule->uid))) return -1;
    int result = rtnl_transact(sock, &request.header, NULL, NULL);
    return !add && (result == ESRCH || result == ENOENT) ? 0 : result;
}

static int change_address(struct rtnl_socket sock, uint32_t index, bool add) {
    struct in6_addr source = fallback_source(index);
    struct rtnl_request request = {0};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
    request.header.nlmsg_type = add ? RTM_NEWADDR : RTM_DELADDR;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
        (add ? NLM_F_CREATE | NLM_F_EXCL : 0);
    request.body.address.ifa_family = AF_INET6;
    request.body.address.ifa_prefixlen = 128U;
    request.body.address.ifa_index = index;
    request.body.address.ifa_flags = add ? IFA_F_NODAD : 0U;
    if (rtnl_attribute_add(&request, IFA_LOCAL, &source, sizeof(source)) ||
        rtnl_attribute_add(&request, IFA_ADDRESS, &source, sizeof(source))) return -1;
    int result = rtnl_transact(sock, &request.header, NULL, NULL);
    return !add && (result == EADDRNOTAVAIL || result == ENODEV) ? 0 : result;
}

static int change_route(struct rtnl_socket sock, uint32_t index, bool add) {
    struct in6_addr source = fallback_source(index);
    struct rtnl_request request = {0};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
    request.header.nlmsg_type = add ? RTM_NEWROUTE : RTM_DELROUTE;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
        (add ? NLM_F_CREATE | NLM_F_EXCL : 0);
    request.body.route.rtm_family = AF_INET6;
    request.body.route.rtm_dst_len = 3U;
    request.body.route.rtm_protocol = RTPROT_STATIC;
    request.body.route.rtm_type = RTN_UNICAST;
    if (rtnl_attribute_u32(&request, RTA_TABLE, ASTERISKD_IPV6_FALLBACK_TABLE) ||
        rtnl_attribute_add(&request, RTA_DST, destination, sizeof(destination)) ||
        rtnl_attribute_u32(&request, RTA_OIF, index) ||
        rtnl_attribute_u32(&request, RTA_PRIORITY, FALLBACK_METRIC) ||
        (add && rtnl_attribute_add(&request, RTA_PREFSRC, &source, sizeof(source)))) return -1;
    int result = rtnl_transact(sock, &request.header, NULL, NULL);
    return !add && (result == ESRCH || result == ENODEV) ? 0 : result;
}

static void reset_rules(void *opaque) {
    struct fallback_snapshot *state = opaque;
    state->count = 0U;
    state->rule_conflict = state->missing_uid = state->unsorted = false;
    if (state->network) {
        state->network->netd_network_count = 0U;
        state->network->default_table = 0U;
    }
}

static int collect_rule(const struct nlmsghdr *message, void *opaque) {
    struct fallback_snapshot *state = opaque;
    if (message->nlmsg_type != RTM_NEWRULE) return 0;
    struct netd_rule rule;
    if (asteriskd_netd_parse_rule((const unsigned char *)message, message->nlmsg_len, &rule))
        return -1;
    if (rule.table != ASTERISKD_IPV6_FALLBACK_TABLE) {
        if (rule.priority == ASTERISKD_IPV6_FALLBACK_PRIORITY) state->rule_conflict = true;
        return state->network ? asteriskd_netd_track_uplink(state->network, &rule) : 0;
    }
    if (rule.priority != ASTERISKD_IPV6_FALLBACK_PRIORITY ||
        rule.fwmask != FALLBACK_MASK || rule.fwmark > ASTERISKD_NETD_FWMARK_NET_ID ||
        strcmp(rule.input_interface_name, "lo") || rule.interface_name[0] ||
        rule.source_prefix || rule.destination_prefix || rule.tos || rule.other_selectors) {
        state->rule_conflict = true;
        return 0;
    }
    if (!rule.uid_range || rule.uid_end > INT32_MAX || rule.uid_start > rule.uid_end) {
        if (!rule.uid_range) state->missing_uid = true;
        state->rule_conflict = true;
        return 0;
    }
    if (state->count == state->capacity) {
        size_t capacity = state->capacity ? state->capacity * 2U : 16U;
        if (capacity > SIZE_MAX / sizeof(*state->rules)) return -1;
        void *grown = realloc(state->rules, capacity * sizeof(*state->rules));
        if (!grown) return -1;
        state->rules = grown;
        state->capacity = capacity;
    }
    struct fallback_rule current = {{rule.uid_start, rule.uid_end}, rule.fwmark};
    if (state->count && rule_compare(&state->rules[state->count - 1U], &current) > 0)
        state->unsorted = true;
    state->rules[state->count++] = current;
    return 0;
}

static int read_rules(struct rtnl_socket sock, struct fallback_snapshot *state) {
    reset_rules(state);
    if (rtnl_dump(sock, RTM_GETRULE, AF_INET6, collect_rule, reset_rules, state)) return -1;
    if (state->unsorted) qsort(state->rules, state->count, sizeof(*state->rules), rule_compare);
    return 0;
}

static void reset_addresses(void *opaque) {
    struct fallback_snapshot *state = opaque;
    state->address_count = state->ipv6_count = 0U;
    state->ipv4 = state->native_ipv6 = false;
}

static int collect_address(const struct nlmsghdr *message, void *opaque) {
    struct fallback_snapshot *state = opaque;
    if (message->nlmsg_type != RTM_NEWADDR) return 0;
    if (message->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrmsg))) return -1;
    const struct ifaddrmsg *info = NLMSG_DATA(message);
    bool uplink = info->ifa_index == state->uplink && info->ifa_scope == RT_SCOPE_UNIVERSE;
    int length = IFA_PAYLOAD(message);
    for (const struct rtattr *attr = IFA_RTA(info); RTA_OK(attr, length);
            attr = RTA_NEXT(attr, length)) {
        if (attr->rta_type != IFA_ADDRESS) continue;
        const unsigned char *addr = RTA_DATA(attr);
        if (info->ifa_family == AF_INET && RTA_PAYLOAD(attr) == 4U && uplink &&
            addr[0] && addr[0] != 127 && !(addr[0] == 169 && addr[1] == 254)) state->ipv4 = true;
        if (info->ifa_family != AF_INET6 || RTA_PAYLOAD(attr) != 16U) continue;
        struct in6_addr source = fallback_source(info->ifa_index);
        if (info->ifa_prefixlen == 128 && !memcmp(addr, &source, sizeof(source))) {
            if (state->address_count == ASTERISKD_MAX_ADDRESSES) return -1;
            state->addresses[state->address_count++] = info->ifa_index;
        } else {
            ++state->ipv6_count;
            if (uplink && (addr[0] & 0xe0U) == 0x20U) state->native_ipv6 = true;
        }
    }
    return 0;
}

static void reset_routes(void *opaque) {
    struct fallback_snapshot *state = opaque;
    state->route = 0U;
    state->route_conflict = state->native_route = state->missing_source = false;
}

static int collect_route(const struct nlmsghdr *message, void *opaque) {
    struct fallback_snapshot *state = opaque;
    if (message->nlmsg_type != RTM_NEWROUTE) return 0;
    struct rtnl_route_entry route;
    if (rtnl_route_parse(message, &route)) return -1;
    const struct rtmsg *header = route.header;
    if (route.table != ASTERISKD_IPV6_FALLBACK_TABLE) {
        if (state->uplink && route.table == state->uplink + ASTERISKD_NETD_TABLE_OFFSET &&
            !header->rtm_dst_len && header->rtm_type == RTN_UNICAST) state->native_route = true;
        return 0;
    }
    struct in6_addr source = fallback_source(route.oif);
    // The kernel can clear RTA_PREFSRC when the address is removed independently.
    if (!state->route && route.oif && !route.unknown && !route.gateway &&
        header->rtm_protocol == RTPROT_STATIC && header->rtm_type == RTN_UNICAST &&
        header->rtm_dst_len == 3U && !header->rtm_src_len && route.priority == FALLBACK_METRIC &&
        route.destination && !memcmp(route.destination, destination, sizeof(destination)) &&
        (route.preferred_source ? !memcmp(route.preferred_source, &source, sizeof(source))
                                : state->count != 0U)) {
        state->route = route.oif;
        state->missing_source = !route.preferred_source;
    } else {
        state->route_conflict = true;
    }
    return 0;
}

static int read_routes(struct rtnl_socket sock, struct fallback_snapshot *state) {
    reset_routes(state);
    return rtnl_dump(sock, RTM_GETROUTE, AF_INET6, collect_route, reset_routes, state);
}

static bool rules_match(const struct fallback_snapshot *state,
    const struct fallback_rule *wanted, size_t count) {
    if (state->count != count) return false;
    for (size_t i = 0; i < count; ++i)
        if (rule_compare(&state->rules[i], &wanted[i])) return false;
    return true;
}

static int sync_rules(struct rtnl_socket sock, struct fallback_snapshot *state,
    const struct fallback_rule *wanted, size_t count) {
    size_t i = 0U, j = 0U;
    int result = 0;
    while (i < state->count || j < count) {
        int order = i == state->count ? 1 : j == count ? -1 :
            rule_compare(&state->rules[i], &wanted[j]);
        if (order < 0) result = change_rule(sock, &state->rules[i], false);
        if (order > 0) result = change_rule(sock, &wanted[j], true);
        if (result) break;
        if (order <= 0) ++i;
        if (order >= 0) ++j;
    }
    if (!result && !count) return 0;
    // A kernel ignoring FRA_UID_RANGE can ACK the first pair, then reject
    // another UID with EEXIST. Inspect both outcomes before publishing a route.
    if (!result || result == EEXIST) {
        result = read_rules(sock, state);
        if (!result) {
            if (!state->rule_conflict && rules_match(state, wanted, count)) return 0;
            result = state->missing_uid ? EOPNOTSUPP : EAGAIN;
        }
    }
    // Roll back with the original requests even when selectors were silently discarded.
    for (size_t k = 0; k < j; ++k) (void)change_rule(sock, &wanted[k], false);
    return result;
}

static int reconcile(struct rtnl_socket sock, struct fallback_snapshot *state,
    const struct fallback_rule *wanted, size_t count) {
    uint32_t index = count ? state->uplink : 0U;
    bool same = rules_match(state, wanted, count);
    if (state->route && (state->route != index || !same || state->missing_source)) {
        if (change_route(sock, state->route, false)) return -1;
        state->route = 0U;
    }
    bool has_address = false;
    for (size_t i = 0; i < state->address_count; ++i) {
        if (state->addresses[i] == index) has_address = true;
        else if (change_address(sock, state->addresses[i], false)) return -1;
    }
    int result = same ? 0 : sync_rules(sock, state, wanted, count);
    if (result || !index) return result;
    if (!has_address) {
        result = change_address(sock, index, true);
        if (result) return result;
    }
    if (!state->route) {
        result = change_route(sock, index, true);
        // Older kernels can acknowledge NODAD before the source is usable.
        if (result == EINVAL && !has_address) {
            const struct timespec delay = {.tv_nsec = 10000000L};
            (void)nanosleep(&delay, NULL);
            result = change_route(sock, index, true);
        }
        // A kernel that discards PREFSRC must not drive an endless delete/add loop.
        if (result) return result;
        if (read_routes(sock, state) || state->route != index || state->route_conflict) return -1;
        if (state->missing_source) return EOPNOTSUPP;
    }
    return 0;
}

static int fallback_sync(struct asteriskd_network_runtime *network, bool *cleanup_required) {
    struct rtnl_socket sock = rtnl_open(FALLBACK_BUDGET_MS);
    if (sock.fd < 0) return -1;
    struct fallback_snapshot state = {.network = network};
    struct fallback_rule *wanted = NULL;
    size_t count = 0U;
    int result = -1;
    if (read_rules(sock, &state)) goto done;
    state.network = NULL;
    if (network) state.uplink = asteriskd_netd_uplink(network, &state.net_id);
    if (rtnl_dump(sock, RTM_GETADDR, AF_UNSPEC, collect_address, reset_addresses, &state) ||
        read_routes(sock, &state)) goto done;
    if (state.count || state.address_count || state.route) *cleanup_required = true;
    if (network && state.uplink && state.ipv4 && !state.native_ipv6 && !state.native_route &&
        !state.rule_conflict && !state.route_conflict &&
        state.ipv6_count < ASTERISKD_MAX_ADDRESSES) {
        wanted = policy_rules(network->config, state.net_id, &count);
        if (!wanted) goto done;
    }
    if (count) *cleanup_required = true;
    result = reconcile(sock, &state, wanted, count);
    if (!result) *cleanup_required = count != 0U;
done:
    free(wanted);
    free(state.rules);
    (void)close(sock.fd);
    return result;
}

void asteriskd_supervisor_ipv6_fallback_clear(struct asteriskd_system_supervisor *system) {
    // Also called once after winning the control listener, independent of the
    // new configuration. Do not rely on an old instance's saved state.
    // An incomplete first scan warrants another attempt, but on its own
    // cannot establish ownership or make the mandatory network teardown fail.
    system->ipv6_scan_pending = fallback_sync(NULL, &system->ipv6_cleanup_required) != 0;
    if (system->ipv6_scan_pending)
        (void)asteriskd_log_line(&system->logger, ASTERISKD_LOG_LEVEL_WARNING,
            ASTERISKD_COMPONENT_NETWORK, ASTERISKD_LOG_EVENT_CAPABILITY_ADJUSTED,
            "IPv6 UID routing cleanup incomplete");
}

bool asteriskd_supervisor_ipv6_sync_ready(const struct asteriskd_system_supervisor *system) {
    return system->network_opened && system->rules_verified && !system->cleanup_in_progress &&
        system->state.phase == ASTERISKD_PHASE_RUNNING;
}

void asteriskd_supervisor_ipv6_fallback_sync(struct asteriskd_system_supervisor *system) {
    if (!asteriskd_supervisor_ipv6_sync_ready(system)) return;
    system->ipv6_initial_sync = false;
    struct asteriskd_network_runtime *network = &system->network;
    if (!network->ipv6_fallback || network->ipv6_failures >= ASTERISKD_IPV6_FAILURE_LIMIT) {
        if (system->ipv6_cleanup_required || system->ipv6_scan_pending)
            asteriskd_supervisor_ipv6_fallback_clear(system);
        return;
    }
    int result = fallback_sync(network, &system->ipv6_cleanup_required);
    if (!result) {
        system->ipv6_scan_pending = false;
        network->ipv6_failures = 0U;
        return;
    }
    if (system->ipv6_cleanup_required) asteriskd_supervisor_ipv6_fallback_clear(system);
    // Only unsupported operations disable the feature for this cycle.
    // A disabled uplink or a source that is not ready can recover.
    if (result == EOPNOTSUPP || result == EAFNOSUPPORT) {
        network->ipv6_fallback = false;
    } else if (++network->ipv6_failures < ASTERISKD_IPV6_FAILURE_LIMIT) {
        int64_t now;
        if (!asteriskd_supervisor_runtime_clock(system, &now))
            asteriskd_network_schedule_ipv6(network, (uint64_t)now);
    }
    (void)asteriskd_log_line(&system->logger, ASTERISKD_LOG_LEVEL_WARNING,
        ASTERISKD_COMPONENT_NETWORK, ASTERISKD_LOG_EVENT_CAPABILITY_ADJUSTED,
        network->ipv6_fallback ? "IPv6 UID routing deferred | Normal proxy routing retained"
                               : "IPv6 UID routing unavailable | Normal proxy routing retained");
}

#endif
