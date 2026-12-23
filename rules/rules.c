// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "rules/rules.h"

#include <errno.h>
#include <string.h>

_Static_assert((ASTERISKD_DNS_PROXY_ROUTE_MARK & ASTERISKD_MARK_MASK) == ASTERISKD_PRIMARY_MARK &&
    (ASTERISKD_DNS_DIRECT_MARK & ASTERISKD_MARK_MASK) != ASTERISKD_PRIMARY_MARK,
    "one proxy policy rule must cover normal and intercepted DNS traffic");

struct asteriskd_private_chain_group *asteriskd_rules_add_private_group(
    struct asteriskd_rule_transaction_plan *plan,
    enum asteriskd_ip_family family,
    enum asteriskd_ip_table table,
    enum asteriskd_chain_id chain_id) {
    if (plan->private_group_count >= ASTERISKD_RULE_TRANSACTION_MAX_GROUPS) return NULL;
    struct asteriskd_private_chain_group *group =
        &plan->private_groups[plan->private_group_count++];
    memset(group, 0, sizeof(*group));
    group->family = family;
    group->table = table;
    group->chain_id = chain_id;
    group->operation.kind = ASTERISKD_RESOURCE_OPERATION_IPTABLES_CHAIN;
    group->operation.resource.iptables_chain.family = family;
    group->operation.resource.iptables_chain.table = table;
    group->operation.resource.iptables_chain.chain_id = chain_id;
    return group;
}

struct asteriskd_traffic_hook_group *asteriskd_rules_add_hook_group(
    struct asteriskd_rule_transaction_plan *plan,
    enum asteriskd_ip_family family,
    enum asteriskd_ip_table table,
    enum asteriskd_chain_id chain_id,
    enum asteriskd_rule_id rule_id) {
    if (plan->hook_group_count >= ASTERISKD_RULE_TRANSACTION_MAX_GROUPS) return NULL;
    struct asteriskd_traffic_hook_group *group = &plan->hook_groups[plan->hook_group_count++];
    memset(group, 0, sizeof(*group));
    group->family = family;
    group->table = table;
    group->chain_id = chain_id;
    group->rule_id = rule_id;
    group->operation.kind = ASTERISKD_RESOURCE_OPERATION_IPTABLES_RULE;
    group->operation.resource.iptables_rule.family = family;
    group->operation.resource.iptables_rule.table = table;
    group->operation.resource.iptables_rule.chain_id = chain_id;
    group->operation.resource.iptables_rule.rule_id = rule_id;
    return group;
}


int asteriskd_rules_add_private_name(struct asteriskd_private_chain_group *group, const char *name) {
    if (group == NULL || group->name_count >= ASTERISKD_RULE_TRANSACTION_MAX_NAMES) {
        return ASTERISKD_CONFIG_INVALID;
    }
    return asteriskd_copy_string(group->names[group->name_count++], ASTERISKD_MAX_CHAIN_NAME, name);
}
int asteriskd_rules_add_jump(struct asteriskd_traffic_hook_group *group,
    enum asteriskd_builtin_chain builtin, bool insert_at_head, enum asteriskd_hook_match match,
    const char *target) {
    if (!group || group->hook_count >= ASTERISKD_RULE_TRANSACTION_MAX_HOOKS)
        return ASTERISKD_CONFIG_INVALID;
    struct asteriskd_traffic_hook *hook = &group->hooks[group->hook_count++];
    hook->builtin_chain = builtin;
    hook->insert_at_head = insert_at_head;
    hook->match = match;
    hook->verdict = ASTERISKD_HOOK_JUMP;
    return asteriskd_copy_string(hook->jump_target, sizeof(hook->jump_target), target);
}

static int asteriskd_rules_add_echo(
    struct asteriskd_rule_transaction_plan *plan, enum asteriskd_ip_family family, bool hotspot) {
    bool ipv6 = family == ASTERISKD_IP_FAMILY_IPV6;
    enum asteriskd_ip_table table = ipv6 ? ASTERISKD_IP_TABLE_MANGLE : ASTERISKD_IP_TABLE_NAT;
    enum asteriskd_chain_id chain = ipv6 ? ASTERISKD_CHAIN_FAKE_ICMP6 : ASTERISKD_CHAIN_FAKE_DNS;
    enum asteriskd_rule_id rule =
        ipv6 ? ASTERISKD_RULE_FAKE_ICMP6_ENTRY : ASTERISKD_RULE_FAKE_DNS_ENTRY;
    const struct asteriskd_owned_resource_catalog *catalog =
        asteriskd_owned_resource_catalog();
    const char *output = ipv6 ? catalog->fake_icmp6_output_chain : catalog->fake_dns_output_chain;
    const char *prerouting =
        ipv6 ? catalog->fake_icmp6_prerouting_chain : catalog->fake_dns_prerouting_chain;
    struct asteriskd_private_chain_group *group =
        asteriskd_rules_add_private_group(plan, family, table, chain);
    if (group == NULL ||
        asteriskd_copy_string(group->names[0], ASTERISKD_MAX_CHAIN_NAME, output) != 0 ||
        (hotspot &&
            asteriskd_copy_string(group->names[1], ASTERISKD_MAX_CHAIN_NAME, prerouting) != 0)) {
        return ASTERISKD_CONFIG_INVALID;
    }
    group->name_count = hotspot ? 2U : 1U;
    struct asteriskd_traffic_hook_group *hooks =
        asteriskd_rules_add_hook_group(plan, family, table, chain, rule);
    enum asteriskd_hook_match match = ipv6 ? ASTERISKD_HOOK_ICMP6 : ASTERISKD_HOOK_ANY;
    if (asteriskd_rules_add_jump(hooks, ASTERISKD_BUILTIN_OUTPUT, true, match, output) != 0 ||
        (hotspot &&
            asteriskd_rules_add_jump(
                hooks, ASTERISKD_BUILTIN_PREROUTING, true, match, prerouting) != 0))
        return ASTERISKD_CONFIG_INVALID;
    return 0;
}

/*
 * The stats guard must be the first OUTPUT rule. The plan applies hook groups
 * in insertion order, so this head-inserting hook is added after the mode
 * hooks: its "-I 1" runs last and leaves the guard ahead of them. Appending it
 * would let an earlier ACCEPT bypass the guard.
 */
static int asteriskd_rules_add_stats_guard(
    struct asteriskd_rule_transaction_plan *plan,
    const struct asteriskd_config *config) {
    if (!config->has_stats_api) return 0;
    static const char *const chain_name = "ASTERISK_XRAY_STATS4";
    struct asteriskd_private_chain_group *chain = asteriskd_rules_add_private_group(
        plan, ASTERISKD_IP_FAMILY_IPV4, ASTERISKD_IP_TABLE_FILTER,
        ASTERISKD_CHAIN_STATS_GUARD);
    if (chain == NULL || chain->name_count >= ASTERISKD_RULE_TRANSACTION_MAX_NAMES) {
        return ASTERISKD_CONFIG_INVALID;
    }
    if (asteriskd_copy_string(chain->names[chain->name_count++],
            ASTERISKD_MAX_CHAIN_NAME, chain_name) != 0) {
        return ASTERISKD_CONFIG_INVALID;
    }
    struct asteriskd_traffic_hook_group *hook = asteriskd_rules_add_hook_group(
        plan, ASTERISKD_IP_FAMILY_IPV4, ASTERISKD_IP_TABLE_FILTER,
        ASTERISKD_CHAIN_STATS_GUARD, ASTERISKD_RULE_STATS_GUARD_ENTRY);
    if (hook == NULL) return ASTERISKD_CONFIG_INVALID;
    return asteriskd_rules_add_jump(
        hook, ASTERISKD_BUILTIN_OUTPUT, true, ASTERISKD_HOOK_ANY, chain_name);
}

static bool stats_guard_is_last_output_head_hook(
    const struct asteriskd_rule_transaction_plan *plan) {
    bool seen_guard = false;
    for (size_t group_index = 0U; group_index < plan->hook_group_count; ++group_index) {
        const struct asteriskd_traffic_hook_group *group = &plan->hook_groups[group_index];
        bool guard_group = group->chain_id == ASTERISKD_CHAIN_STATS_GUARD &&
            group->rule_id == ASTERISKD_RULE_STATS_GUARD_ENTRY;
        for (size_t hook_index = 0U; hook_index < group->hook_count; ++hook_index) {
            const struct asteriskd_traffic_hook *hook = &group->hooks[hook_index];
            if (hook->builtin_chain != ASTERISKD_BUILTIN_OUTPUT || !hook->insert_at_head) continue;
            if (seen_guard) return false;
            if (guard_group) seen_guard = true;
        }
    }
    return seen_guard;
}

int asteriskd_rule_transaction_plan_build(const struct asteriskd_config *config,
    struct asteriskd_rule_transaction_plan *plan) {
    if (plan != NULL) memset(plan, 0, sizeof(*plan));
    if (config == NULL || plan == NULL) return ASTERISKD_CONFIG_INVALID;
    int result = 0;
    if (asteriskd_mode_core_managed(config->mode)) {
        bool supported_core =
            config->owner == ASTERISKD_OWNER_BOX && config->core_type == ASTERISKD_CORE_SING_BOX;
        if (config->mode == ASTERISKD_MODE_TUN) {
            supported_core |=
                config->owner == ASTERISKD_OWNER_META && config->core_type == ASTERISKD_CORE_MIHOMO;
        }
        if (!supported_core) {
            return ASTERISKD_CONFIG_UNSUPPORTED_COMBINATION;
        }
        if (!config->enable_fake_icmp) {
            plan->no_op = true;
            return 0;
        }
        // The core owns routing. Only the independent Echo overlay is ours.
    } else if (config->mode == ASTERISKD_MODE_TPROXY) {
        result = asteriskd_tproxy_rule_transaction_plan_build(config, plan);
    } else if (config->mode == ASTERISKD_MODE_TUN2SOCKS) {
        result = asteriskd_tun_rule_transaction_plan_build(config, plan);
    } else if (config->mode != ASTERISKD_MODE_BPF2SOCKS) {
        result = ASTERISKD_CONFIG_INVALID;
    }
    if (result != 0) return result;
    if (config->mode == ASTERISKD_MODE_BPF2SOCKS &&
        (config->enable_ipv6 || config->enable_local_dns)) {
        if (plan->route_count >= ASTERISKD_RULE_TRANSACTION_MAX_ROUTES) {
            return ASTERISKD_CONFIG_INVALID;
        }
        struct asteriskd_route_effect *route = &plan->routes[plan->route_count++];
        memset(route, 0, sizeof(*route));
        route->kind = ASTERISKD_ROUTE_EFFECT_ROUTE;
        route->family = ASTERISKD_IP_FAMILY_IPV6;
        route->table = 255U;
        route->local_route = true;
        route->route_id = ASTERISKD_ROUTE_TOKEN;
        if (asteriskd_copy_string(
                route->destination, sizeof(route->destination), "fd7a:7374:6572:6973::/64") != 0 ||
            asteriskd_copy_string(route->interface_name, sizeof(route->interface_name), "lo") !=
                0) {
            return ASTERISKD_CONFIG_INVALID;
        }
    }
    bool hotspot = config->hotspot_interface_count != 0U;
    if (config->enable_fake_icmp) {
        if (asteriskd_rules_add_echo(plan, ASTERISKD_IP_FAMILY_IPV4, hotspot) != 0 ||
            asteriskd_rules_add_echo(plan, ASTERISKD_IP_FAMILY_IPV6, hotspot) != 0)
            return ASTERISKD_CONFIG_INVALID;
        if (config->enable_ipv6 &&
            asteriskd_rules_add_icmp6_route(plan, config->mode == ASTERISKD_MODE_TPROXY) != 0)
            return ASTERISKD_CONFIG_INVALID;
    } else if (config->enable_fake_dns) {
        // The legacy FakeIP redirect also applies to unselected incoming interfaces.
        if (asteriskd_rules_add_echo(plan, ASTERISKD_IP_FAMILY_IPV4, true) != 0)
            return ASTERISKD_CONFIG_INVALID;
    }
    if (asteriskd_rules_add_stats_guard(plan, config) != 0) {
        return ASTERISKD_CONFIG_INVALID;
    }
    if (config->has_stats_api && !stats_guard_is_last_output_head_hook(plan)) {
        return ASTERISKD_CONFIG_INVALID;
    }
    return 0;
}
