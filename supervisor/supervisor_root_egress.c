// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "supervisor/supervisor.h"

#if defined(__linux__) || defined(__ANDROID__)

#include "network/netd.h"
#include "supervisor/rtnl.h"

// A private protocol identifies our rule across restarts, even if another
// tool uses the same priority and selectors.
#define ROOT_EGRESS_PROTOCOL 0xa5U
#define ROOT_EGRESS_BUDGET_MS 1500

struct egress_snapshot {
    uint32_t target;
    uint32_t owned;
    bool conflict;
};

static void reset_snapshot(void *opaque) {
    memset(opaque, 0, sizeof(struct egress_snapshot));
}

static int collect_rule(const struct nlmsghdr *message, void *opaque) {
    if (message->nlmsg_type != RTM_NEWRULE) return 0;
    struct egress_snapshot *state = opaque;
    struct netd_rule rule;
    if (asteriskd_netd_parse_rule((const unsigned char *)message, message->nlmsg_len, &rule))
        return -1;
    if (rule.priority != ASTERISKD_NETD_DEFAULT_PRIORITY &&
        rule.priority != ASTERISKD_ROOT_EGRESS_PRIORITY) return 0;
    bool local = rule.table && !rule.other_selectors && !rule.source_prefix &&
        !rule.destination_prefix && !rule.tos && !rule.interface_name[0] &&
        !strcmp(rule.input_interface_name, "lo");
    if (rule.priority == ASTERISKD_NETD_DEFAULT_PRIORITY) {
        // Follow netd's table independently of the permissions in its fwmark.
        if (local && !rule.uid_range) {
            if (state->target && state->target != rule.table) state->conflict = true;
            state->target = rule.table;
        }
    } else if (local && rule.protocol == ROOT_EGRESS_PROTOCOL &&
        rule.uid_range && !rule.uid_start && !rule.uid_end &&
        !rule.fwmark && rule.fwmask == UINT32_MAX) {
        state->owned = rule.table;
    } else {
        state->conflict = true;
    }
    return 0;
}

static int change_rule(struct rtnl_socket sock, int family, uint32_t table, bool add) {
    struct rtnl_request request = {0};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(struct fib_rule_hdr));
    request.header.nlmsg_type = add ? RTM_NEWRULE : RTM_DELRULE;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
        (add ? NLM_F_CREATE | NLM_F_EXCL : 0);
    request.body.rule.family = (unsigned char)family;
    request.body.rule.action = FR_ACT_TO_TBL;
    const struct fib_rule_uid_range root = {0, 0};
    const uint8_t protocol = ROOT_EGRESS_PROTOCOL;
    if (rtnl_attribute_u32(&request, FRA_TABLE, table) ||
        rtnl_attribute_u32(&request, FRA_PRIORITY, ASTERISKD_ROOT_EGRESS_PRIORITY) ||
        rtnl_attribute_add(&request, FRA_PROTOCOL, &protocol, sizeof(protocol)) ||
        rtnl_attribute_add(&request, FRA_IIFNAME, "lo", sizeof("lo")) ||
        rtnl_attribute_u32(&request, FRA_FWMARK, 0U) ||
        rtnl_attribute_u32(&request, FRA_FWMASK, UINT32_MAX) ||
        rtnl_attribute_add(&request, FRA_UID_RANGE, &root, sizeof(root))) return -1;
    int result = rtnl_transact(sock, &request.header, NULL, NULL);
    return !add && (result == ESRCH || result == ENOENT) ? 0 : result;
}

static int sync_family(struct rtnl_socket sock, int family, bool active, bool *owned) {
    struct egress_snapshot state = {0};
    if (rtnl_dump(sock, RTM_GETRULE, family, collect_rule, reset_snapshot, &state)) return -1;
    uint32_t target = active && !state.conflict ? state.target : 0U;
    *owned = state.owned != 0U;
    if (state.owned == target) return 0;
    if (*owned && change_rule(sock, family, state.owned, false)) return -1;
    *owned = false;
    if (!target) return 0;
    int result = change_rule(sock, family, target, true);
    // A lost ACK still leaves cleanup responsible for checking the actual rule.
    if (result) {
        *owned = result < 0;
        return -1;
    }
    // Older kernels may silently ignore a selector. Never retain a broader rule.
    reset_snapshot(&state);
    if (rtnl_dump(sock, RTM_GETRULE, family, collect_rule, reset_snapshot, &state) ||
        state.owned != target || state.target != target || state.conflict) {
        *owned = change_rule(sock, family, target, false) != 0;
        return -1;
    }
    *owned = true;
    return 0;
}

void asteriskd_supervisor_root_egress(
    struct asteriskd_system_supervisor *system, uint32_t groups) {
    const struct asteriskd_network_runtime *network = &system->network;
    uint32_t active = 0U;
    if (system->network_opened) {
        active = network->groups & asteriskd_root_egress_groups(network->config);
        groups &= active | system->root_egress_owned;
    }
    if (!groups) return;
    struct rtnl_socket sock = rtnl_open(ROOT_EGRESS_BUDGET_MS);
    bool failed = sock.fd < 0;
    if (sock.fd >= 0) {
        const uint32_t rules[] = {
            ASTERISKD_NETWORK_GROUP_IPV4_RULE, ASTERISKD_NETWORK_GROUP_IPV6_RULE};
        for (size_t i = 0; i < sizeof(rules) / sizeof(rules[0]); ++i) {
            uint32_t group = rules[i];
            if (!(groups & group)) continue;
            bool owned = (system->root_egress_owned & group) != 0U;
            if (sync_family(sock, i ? AF_INET6 : AF_INET, (active & group) != 0U, &owned))
                failed = true;
            if (owned) system->root_egress_owned |= group;
            else system->root_egress_owned &= ~group;
        }
        (void)close(sock.fd);
    }
    if (failed)
        (void)asteriskd_log_line(&system->logger, ASTERISKD_LOG_LEVEL_WARNING,
            ASTERISKD_COMPONENT_NETWORK, ASTERISKD_LOG_EVENT_CAPABILITY_ADJUSTED,
            "ROOT default egress rule sync incomplete");
}

#endif
