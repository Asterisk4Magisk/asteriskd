// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_RULES_RULES_H
#define ASTERISKD_RULES_RULES_H

#include "resources/resources.h"
#include "rules/marks.h"

#define ASTERISKD_TC_BPF_FLAG_ACT_DIRECT UINT32_C(1)
#define ASTERISKD_TC_PARENT_CLSACT_INGRESS UINT32_C(0xfffffff2)
#define ASTERISKD_TC_PARENT_CLSACT_EGRESS UINT32_C(0xfffffff3)
#define ASTERISKD_TC_PARENT_CLSACT UINT32_C(0xfffffff1)
#define ASTERISKD_TC_HANDLE_CLSACT UINT32_C(0xffff0000)

/* Both normal and DNS proxy marks must precede Android's explicit network rule. */
#define ASTERISKD_ROUTE_RULE_PRIORITY 12999U
#define ASTERISKD_ICMP6_RULE_PRIORITY 8990U
#define ASTERISKD_ROOT_EGRESS_PRIORITY 31989U
#define ASTERISKD_IPV6_FALLBACK_PRIORITY 31990U
#define ASTERISKD_IPV6_FALLBACK_TABLE 28661U
#define ASTERISKD_TPROXY_TABLE 160U
#define ASTERISKD_TUN_TABLE 168U
#define ASTERISKD_RULE_TRANSACTION_MAX_GROUPS 12U
#define ASTERISKD_RULE_TRANSACTION_MAX_NAMES 4U
#define ASTERISKD_RULE_TRANSACTION_MAX_HOOKS 4U
#define ASTERISKD_XTABLES_MAX_HOOK_ARGUMENTS 10U
#define ASTERISKD_RULE_TRANSACTION_MAX_ROUTES 8U

enum asteriskd_builtin_chain {
    ASTERISKD_BUILTIN_PREROUTING,
    ASTERISKD_BUILTIN_INPUT,
    ASTERISKD_BUILTIN_FORWARD,
    ASTERISKD_BUILTIN_OUTPUT,
    ASTERISKD_BUILTIN_COUNT,
};

enum asteriskd_hook_verdict {
    ASTERISKD_HOOK_JUMP,
    ASTERISKD_HOOK_DROP,
    ASTERISKD_HOOK_REJECT,
    ASTERISKD_HOOK_COUNT,
};

struct asteriskd_private_chain_group {
    enum asteriskd_ip_family family;
    enum asteriskd_ip_table table;
    enum asteriskd_chain_id chain_id;
    char names[ASTERISKD_RULE_TRANSACTION_MAX_NAMES][ASTERISKD_MAX_CHAIN_NAME];
    size_t name_count;
    struct asteriskd_resource_operation operation;
};

struct asteriskd_traffic_hook {
    enum asteriskd_builtin_chain builtin_chain;
    bool insert_at_head;
    enum asteriskd_hook_match match;
    enum asteriskd_hook_verdict verdict;
    char jump_target[ASTERISKD_MAX_CHAIN_NAME];
};

struct asteriskd_traffic_hook_group {
    enum asteriskd_ip_family family;
    enum asteriskd_ip_table table;
    enum asteriskd_chain_id chain_id;
    enum asteriskd_rule_id rule_id;
    struct asteriskd_traffic_hook hooks[ASTERISKD_RULE_TRANSACTION_MAX_HOOKS];
    size_t hook_count;
    struct asteriskd_resource_operation operation;
};

enum asteriskd_route_effect_kind {
    ASTERISKD_ROUTE_EFFECT_IP_RULE,
    ASTERISKD_ROUTE_EFFECT_ROUTE,
};

struct asteriskd_route_effect {
    enum asteriskd_route_effect_kind kind;
    enum asteriskd_ip_family family;
    uint32_t table;
    uint32_t priority;
    uint32_t mark;
    uint32_t mark_mask;
    bool invert_from_all;
    bool local_route;
    bool loopback_source;
    enum asteriskd_ip_rule_id ip_rule_id;
    enum asteriskd_route_id route_id;
    char destination[ASTERISKD_MAX_CIDR];
    char interface_name[ASTERISKD_MAX_INTERFACE_NAME];
};

struct asteriskd_rule_transaction_plan {
    bool no_op;
    struct asteriskd_private_chain_group private_groups[ASTERISKD_RULE_TRANSACTION_MAX_GROUPS];
    size_t private_group_count;
    struct asteriskd_route_effect routes[ASTERISKD_RULE_TRANSACTION_MAX_ROUTES];
    size_t route_count;
    struct asteriskd_traffic_hook_group hook_groups[ASTERISKD_RULE_TRANSACTION_MAX_GROUPS];
    size_t hook_group_count;
};

int asteriskd_rule_transaction_plan_build(
    const struct asteriskd_config *, struct asteriskd_rule_transaction_plan *);
struct asteriskd_private_chain_group *asteriskd_rules_add_private_group(
    struct asteriskd_rule_transaction_plan *plan,
    enum asteriskd_ip_family family,
    enum asteriskd_ip_table table,
    enum asteriskd_chain_id chain_id);
struct asteriskd_traffic_hook_group *asteriskd_rules_add_hook_group(
    struct asteriskd_rule_transaction_plan *plan,
    enum asteriskd_ip_family family,
    enum asteriskd_ip_table table,
    enum asteriskd_chain_id chain_id,
    enum asteriskd_rule_id rule_id);
int asteriskd_rules_add_private_name(struct asteriskd_private_chain_group *group, const char *name);
int asteriskd_rules_add_jump(struct asteriskd_traffic_hook_group *, enum asteriskd_builtin_chain,
    bool insert_at_head, enum asteriskd_hook_match, const char *);
int asteriskd_rules_add_icmp6_route(struct asteriskd_rule_transaction_plan *, bool has_tproxy);
int asteriskd_tproxy_rule_transaction_plan_build(
    const struct asteriskd_config *, struct asteriskd_rule_transaction_plan *);
int asteriskd_tun_rule_transaction_plan_build(
    const struct asteriskd_config *, struct asteriskd_rule_transaction_plan *);

enum asteriskd_rules_slot_state {
    ASTERISKD_RULES_SLOT_ABSENT,
    ASTERISKD_RULES_SLOT_OWNED,
    ASTERISKD_RULES_SLOT_FOREIGN,
};

int asteriskd_ip_rule_output_classify(
    const char *, size_t, const struct asteriskd_route_effect *,
    enum asteriskd_rules_slot_state *);
int asteriskd_ip_route_output_classify(
    const char *, size_t, const struct asteriskd_route_effect *,
    enum asteriskd_rules_slot_state *);

struct asteriskd_rules_backend {
    void *ctx;
    int (*apply_plan)(void *, const struct asteriskd_rule_transaction_plan *);
    int (*apply_private)(void *, const struct asteriskd_private_chain_group *);
    int (*apply_route)(void *, const struct asteriskd_route_effect *);
    int (*apply_hook)(void *, const struct asteriskd_traffic_hook_group *);
    int (*probe_private)(void *, const struct asteriskd_private_chain_group *,
        enum asteriskd_rules_slot_state *);
    int (*probe_route)(void *, const struct asteriskd_route_effect *,
        enum asteriskd_rules_slot_state *);
    int (*probe_hook)(void *, const struct asteriskd_traffic_hook_group *,
        enum asteriskd_rules_slot_state *);
    int (*remove_private)(void *, const struct asteriskd_private_chain_group *);
    int (*remove_route)(void *, const struct asteriskd_route_effect *);
    int (*remove_hook)(void *, const struct asteriskd_traffic_hook_group *);
};

struct asteriskd_rules_runtime {
    struct asteriskd_rule_transaction_plan plan;
    bool private_cleanup_required[ASTERISKD_RULE_TRANSACTION_MAX_GROUPS];
    bool route_cleanup_required[ASTERISKD_RULE_TRANSACTION_MAX_ROUTES];
    bool hook_cleanup_required[ASTERISKD_RULE_TRANSACTION_MAX_GROUPS];
    uint64_t generation;
    bool initialized;
    bool installed;
};

void asteriskd_rules_runtime_init(struct asteriskd_rules_runtime *);
struct asteriskd_xtables_cursor {
    const char *bytes;
    size_t remaining;
    const char *chain;
    size_t chain_length;
    size_t declarations;
    size_t rules;
    bool exhausted;
};

int asteriskd_xtables_cursor_init(struct asteriskd_xtables_cursor *,
    const char *, size_t, const char *);
int asteriskd_xtables_cursor_next(struct asteriskd_xtables_cursor *, const char **, size_t *);
bool asteriskd_xtables_cursor_expect(struct asteriskd_xtables_cursor *,
    const char *const *, size_t);
bool asteriskd_xtables_cursor_complete(struct asteriskd_xtables_cursor *);
#define ASTERISKD_XTABLES_MAX_ECHO_ARGUMENTS 12U
size_t asteriskd_xtables_echo_arguments(
    const struct asteriskd_config *, enum asteriskd_ip_family, const char *, const char **);
size_t asteriskd_xtables_hook_match(enum asteriskd_hook_match, bool explicit_module, const char **);
int asteriskd_xtables_private_chain_counts(
    const char *, size_t, const char *, size_t *, size_t *);
int asteriskd_xtables_save_table_listing(
    const char *, size_t, const char *, struct asteriskd_byte_buffer *);
size_t asteriskd_xtables_hook_arguments(
    const struct asteriskd_traffic_hook *, const char **);
int asteriskd_xtables_rule_output_locate(
    const char *, size_t, const char *, const char *const *, size_t, size_t *, size_t *);
int asteriskd_rules_install(struct asteriskd_rules_runtime *,
    const struct asteriskd_config *, const struct asteriskd_rules_backend *);
int asteriskd_rules_verify(struct asteriskd_rules_runtime *,
    const struct asteriskd_rules_backend *);
int asteriskd_rules_remove(struct asteriskd_rules_runtime *,
    const struct asteriskd_rules_backend *);
int asteriskd_rules_reconcile(struct asteriskd_rules_runtime *,
    const struct asteriskd_rules_backend *);

enum asteriskd_local_bypass_operation_kind {
    ASTERISKD_LOCAL_BYPASS_INSERT,
    ASTERISKD_LOCAL_BYPASS_DELETE,
};

struct asteriskd_local_bypass_operation {
    enum asteriskd_local_bypass_operation_kind kind;
    size_t rule_number;
    char address[64U];
};
#define ASTERISKD_LOCAL_BYPASS_MAX_OPERATIONS (ASTERISKD_MAX_ADDRESSES * 2U)

struct asteriskd_local_bypass_plan {
    struct asteriskd_local_bypass_operation
        operations[ASTERISKD_LOCAL_BYPASS_MAX_OPERATIONS];
    size_t operation_count;
};

int asteriskd_local_address_set_build(
    const struct asteriskd_config *, int,
    const struct asteriskd_interface_address *, size_t,
    struct asteriskd_address_set *, char *, size_t);
int asteriskd_local_bypass_plan_build(
    int, const char *, const char *, const char *,
    const char *, size_t, const struct asteriskd_address_set *,
    struct asteriskd_local_bypass_plan *, char *, size_t);
#define ASTERISKD_HOTSPOT_TC_PRIORITY 1U
#define ASTERISKD_HOTSPOT_TC_HANDLE 1U
#define ASTERISKD_ETH_PROTOCOL_ALL UINT32_C(0x0003)

struct asteriskd_tc_tether_filter {
    uint32_t interface_index;
    uint32_t priority;
    uint32_t handle;
};

/* Returns 1 for an Android IPv6 tether filter, 0 for unrelated traffic, -1 on bad input. */
int asteriskd_tc_decode_tether_filter(const void *, size_t, struct asteriskd_tc_tether_filter *);
bool asteriskd_hotspot_tc_enabled(const struct asteriskd_config *);
bool asteriskd_hotspot_interface_selected(const struct asteriskd_config *, const char *);

enum asteriskd_tc_slot_state {
    ASTERISKD_TC_SLOT_ABSENT,
    ASTERISKD_TC_SLOT_OWNED,
    ASTERISKD_TC_SLOT_COMPATIBLE,
    ASTERISKD_TC_SLOT_FOREIGN,
};

struct asteriskd_tc_interface_probe {
    char interface_name[ASTERISKD_MAX_INTERFACE_NAME];
    uint32_t interface_index;
    uint8_t route_localnet_value;
    enum asteriskd_tc_slot_state qdisc;
    enum asteriskd_tc_slot_state egress;
    enum asteriskd_tc_slot_state ingress;
};

struct asteriskd_tc_plan {
    struct asteriskd_resource_operation operations[4U];
    size_t operation_count;
};

int asteriskd_tc_install_plan_build(
    const struct asteriskd_config *, const struct asteriskd_tc_interface_probe *,
    struct asteriskd_tc_plan *, char *, size_t);

struct asteriskd_tc_filter_expectation {
    uint32_t interface_index;
    uint32_t parent;
    uint32_t protocol;
    uint32_t priority;
    uint32_t handle;
    char bpf_name[ASTERISKD_MAX_INTERFACE_NAME];
    uint32_t bpf_flags;
    uint32_t bpf_flags_gen;
    uint32_t bpf_flags_gen_mask;
    uint64_t program_object_id;
    unsigned char program_tag[ASTERISKD_BPF_PROGRAM_TAG_SIZE];
};

int asteriskd_tc_filter_netlink_decode(
    const void *, size_t, uint32_t, uint32_t,
    const struct asteriskd_tc_filter_expectation *,
    enum asteriskd_rules_slot_state *, bool *, char *, size_t);
int asteriskd_tc_filter_slot_netlink_decode(
    const void *, size_t, uint32_t, uint32_t,
    const struct asteriskd_tc_filter_expectation *,
    enum asteriskd_rules_slot_state *, bool *, char *, size_t);
int asteriskd_tc_qdisc_netlink_decode(
    const void *, size_t, uint32_t, uint32_t, uint32_t,
    enum asteriskd_rules_slot_state *, bool *, char *, size_t);

#endif
