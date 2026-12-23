// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_RESOURCES_RESOURCES_H
#define ASTERISKD_RESOURCES_RESOURCES_H

#include "core/config.h"

struct asteriskd_resource_operation;

enum asteriskd_resource_operation_kind {
    ASTERISKD_RESOURCE_OPERATION_IPTABLES_CHAIN,
    ASTERISKD_RESOURCE_OPERATION_IPTABLES_RULE,
    ASTERISKD_RESOURCE_OPERATION_IP_RULE,
    ASTERISKD_RESOURCE_OPERATION_ROUTE,
    ASTERISKD_RESOURCE_OPERATION_BPF_PIN,
    ASTERISKD_RESOURCE_OPERATION_TC_QDISC,
    ASTERISKD_RESOURCE_OPERATION_TC_FILTER,
    ASTERISKD_RESOURCE_OPERATION_SYSCTL,
};

enum asteriskd_ip_family {
    ASTERISKD_IP_FAMILY_IPV4,
    ASTERISKD_IP_FAMILY_IPV6,
    ASTERISKD_IP_FAMILY_COUNT,
};

enum asteriskd_ip_table {
    ASTERISKD_IP_TABLE_FILTER,
    ASTERISKD_IP_TABLE_NAT,
    ASTERISKD_IP_TABLE_MANGLE,
    ASTERISKD_IP_TABLE_COUNT,
};

enum asteriskd_chain_id {
    ASTERISKD_CHAIN_TPROXY,
    ASTERISKD_CHAIN_ROUTING,
    ASTERISKD_CHAIN_DNS,
    ASTERISKD_CHAIN_FAKE_DNS,
    ASTERISKD_CHAIN_FAKE_ICMP6,
    ASTERISKD_CHAIN_LOCAL_BYPASS,
    ASTERISKD_CHAIN_HOTSPOT,
    ASTERISKD_CHAIN_STATS_GUARD,
    ASTERISKD_CHAIN_COUNT,
};

enum asteriskd_rule_id {
    ASTERISKD_RULE_TPROXY_ENTRY,
    ASTERISKD_RULE_ROUTING_ENTRY,
    ASTERISKD_RULE_DNS_ENTRY,
    ASTERISKD_RULE_FAKE_DNS_ENTRY,
    ASTERISKD_RULE_FAKE_ICMP6_ENTRY,
    ASTERISKD_RULE_LOCAL_BYPASS_ENTRY,
    ASTERISKD_RULE_HOTSPOT_ENTRY,
    ASTERISKD_RULE_STATS_GUARD_ENTRY,
    ASTERISKD_RULE_COUNT,
};

enum asteriskd_ip_rule_id {
    ASTERISKD_IP_RULE_TPROXY,
    ASTERISKD_IP_RULE_TUNNEL,
    ASTERISKD_IP_RULE_TOKEN,
    ASTERISKD_IP_RULE_ICMP6,
    ASTERISKD_IP_RULE_COUNT,
};

enum asteriskd_route_id {
    ASTERISKD_ROUTE_TPROXY,
    ASTERISKD_ROUTE_TUNNEL,
    ASTERISKD_ROUTE_TOKEN,
    ASTERISKD_ROUTE_COUNT,
};

enum asteriskd_pin_id {
    ASTERISKD_PIN_MATCHER_OUTPUT_V4,
    ASTERISKD_PIN_MATCHER_OUTPUT_V6,
    ASTERISKD_PIN_MATCHER_PREROUTING_V4,
    ASTERISKD_PIN_MATCHER_PREROUTING_V6,
    ASTERISKD_PIN_MATCHER_DNS_UID,
    ASTERISKD_PIN_BPF2SOCKS_LOCAL_ADDRESS_V4,
    ASTERISKD_PIN_BPF2SOCKS_LOCAL_ADDRESS_V6,
    ASTERISKD_PIN_BPF2SOCKS_TC_INGRESS,
    ASTERISKD_PIN_BPF2SOCKS_TC_EGRESS,
    ASTERISKD_PIN_COUNT,
};

struct asteriskd_owned_chain {
    enum asteriskd_ip_family family;
    enum asteriskd_ip_table table;
    const char *name;
};

enum asteriskd_hook_match {
    ASTERISKD_HOOK_ANY = 0,
    ASTERISKD_HOOK_DNS_TCP = 6,
    ASTERISKD_HOOK_DNS_UDP = 17,
    ASTERISKD_HOOK_ICMP6 = 58,
};

struct asteriskd_owned_hook {
    enum asteriskd_ip_family family;
    enum asteriskd_ip_table table;
    const char *builtin_chain;
    enum asteriskd_hook_match match;
    const char *target;
};

struct asteriskd_owned_policy_rule {
    enum asteriskd_ip_family family;
    uint32_t table;
    uint32_t priority;
    uint32_t mark;
    uint32_t mark_mask;
    bool invert_from_all;
};

struct asteriskd_owned_token_route {
    enum asteriskd_ip_family family;
    uint32_t table;
    const char *destination;
    const char *interface_name;
};

struct asteriskd_owned_resource_catalog {
    const char *bpf_root;
    const char *b2s_root;
    const char *fake_dns_output_chain;
    const char *fake_dns_prerouting_chain;
    const char *fake_icmp6_output_chain;
    const char *fake_icmp6_prerouting_chain;
    const struct asteriskd_owned_chain *chains;
    size_t chain_count;
    const struct asteriskd_owned_hook *hooks;
    size_t hook_count;
    const struct asteriskd_owned_policy_rule *policy_rules;
    size_t policy_rule_count;
    struct asteriskd_owned_token_route token_route;
};

const struct asteriskd_owned_resource_catalog *asteriskd_owned_resource_catalog(void);
const char *asteriskd_b2s_cgroup_path(void);
const char *asteriskd_owned_pin_path(enum asteriskd_pin_id);

enum asteriskd_reconcile_phase {
    ASTERISKD_RECONCILE_QUIESCE,
    ASTERISKD_RECONCILE_PRIVATE_CHAINS,
    ASTERISKD_RECONCILE_POLICY_ROUTING,
    ASTERISKD_RECONCILE_BPF_PINS,
    ASTERISKD_RECONCILE_PHASE_COUNT,
};

int asteriskd_owned_policy_rule_output_count(
    const char *, size_t, const struct asteriskd_owned_policy_rule *, size_t *);

struct asteriskd_matcher_pin_expectation {
    enum asteriskd_pin_id pin_id;
    char path[ASTERISKD_MAX_PATH];
    char program_name[ASTERISKD_MAX_COMMAND_MARKER];
};

struct asteriskd_matcher_pin_plan {
    struct asteriskd_matcher_pin_expectation pins[5U];
    size_t pin_count;
};

int asteriskd_matcher_pin_plan_build(
    const struct asteriskd_config *, struct asteriskd_matcher_pin_plan *);
int asteriskd_matcher_pin_records_build(
    const struct asteriskd_matcher_pin_plan *, struct asteriskd_resource_operation *,
    size_t, size_t *);

enum asteriskd_qdisc_id {
    ASTERISKD_QDISC_HOTSPOT_CLSACT,
    ASTERISKD_QDISC_COUNT,
};

enum asteriskd_filter_id {
    ASTERISKD_FILTER_HOTSPOT_INGRESS,
    ASTERISKD_FILTER_HOTSPOT_EGRESS,
    ASTERISKD_FILTER_COUNT,
};

enum asteriskd_tc_direction {
    ASTERISKD_TC_DIRECTION_INGRESS,
    ASTERISKD_TC_DIRECTION_EGRESS,
    ASTERISKD_TC_DIRECTION_COUNT,
};

enum asteriskd_program_id {
    ASTERISKD_PROGRAM_BPF2SOCKS_INGRESS,
    ASTERISKD_PROGRAM_BPF2SOCKS_EGRESS,
    ASTERISKD_PROGRAM_COUNT,
};

enum asteriskd_sysctl_id {
    ASTERISKD_SYSCTL_DISABLE_IPV6,
    ASTERISKD_SYSCTL_ROUTE_LOCALNET,
    ASTERISKD_SYSCTL_COUNT,
};

struct asteriskd_iptables_chain_resource {
    enum asteriskd_ip_family family;
    enum asteriskd_ip_table table;
    enum asteriskd_chain_id chain_id;
};

struct asteriskd_iptables_rule_resource {
    enum asteriskd_ip_family family;
    enum asteriskd_ip_table table;
    enum asteriskd_chain_id chain_id;
    enum asteriskd_rule_id rule_id;
};

struct asteriskd_ip_rule_resource {
    enum asteriskd_ip_family family;
    enum asteriskd_ip_rule_id rule_id;
};

struct asteriskd_route_resource {
    enum asteriskd_ip_family family;
    enum asteriskd_route_id route_id;
};

struct asteriskd_bpf_pin_resource {
    enum asteriskd_pin_id pin_id;
};

struct asteriskd_tc_qdisc_resource {
    enum asteriskd_qdisc_id qdisc_id;
    char interface_name[ASTERISKD_MAX_INTERFACE_NAME];
    uint32_t interface_index;
};

struct asteriskd_tc_filter_resource {
    enum asteriskd_filter_id filter_id;
    enum asteriskd_tc_direction direction;
    char interface_name[ASTERISKD_MAX_INTERFACE_NAME];
    uint32_t interface_index;
    enum asteriskd_program_id program_id;
};

struct asteriskd_sysctl_resource {
    enum asteriskd_sysctl_id sysctl_id;
    char interface_name[ASTERISKD_MAX_INTERFACE_NAME];
    uint32_t interface_index;
    uint8_t original_value;
    uint8_t desired_value;
};
#define ASTERISKD_MAX_VOLATILE_EFFECTS 512U

struct asteriskd_effect_backend {
    void *context;
    int (*probe_original)(void *, struct asteriskd_sysctl_resource *, char *, size_t);
    int (*apply)(void *, const struct asteriskd_sysctl_resource *, char *, size_t);
    int (*verify_applied)(void *, const struct asteriskd_sysctl_resource *, char *, size_t);
    int (*undo)(void *, const struct asteriskd_sysctl_resource *, char *, size_t);
    int (*verify_restored)(void *, const struct asteriskd_sysctl_resource *, char *, size_t);
};

struct asteriskd_effect_journal {
    struct asteriskd_sysctl_resource entries[ASTERISKD_MAX_VOLATILE_EFFECTS];
    size_t count;
};

int asteriskd_effect_journal_apply(
    struct asteriskd_effect_journal *, const struct asteriskd_sysctl_resource *,
    const struct asteriskd_effect_backend *, char *, size_t);
int asteriskd_effect_journal_rollback(
    struct asteriskd_effect_journal *, const struct asteriskd_effect_backend *,
    char *, size_t);
/* Restores one journaled effect; an effect that was never applied is a no-op. */
int asteriskd_effect_journal_restore(
    struct asteriskd_effect_journal *, const struct asteriskd_sysctl_resource *,
    const struct asteriskd_effect_backend *, char *, size_t);
/* Drops a journaled effect whose resource no longer exists. */
void asteriskd_effect_journal_forget(
    struct asteriskd_effect_journal *, const struct asteriskd_sysctl_resource *);

struct asteriskd_resource_operation {
    enum asteriskd_resource_operation_kind kind;
    union {
        struct asteriskd_iptables_chain_resource iptables_chain;
        struct asteriskd_iptables_rule_resource iptables_rule;
        struct asteriskd_ip_rule_resource ip_rule;
        struct asteriskd_route_resource route;
        struct asteriskd_bpf_pin_resource bpf_pin;
        struct asteriskd_tc_qdisc_resource tc_qdisc;
        struct asteriskd_tc_filter_resource tc_filter;
        struct asteriskd_sysctl_resource sysctl;
    } resource;
};

enum asteriskd_pin_batch_kind {
    ASTERISKD_PIN_BATCH_MATCHER_IPV4,
    ASTERISKD_PIN_BATCH_MATCHER_DUAL_STACK,
    ASTERISKD_PIN_BATCH_BPF2SOCKS_IPV4,
    ASTERISKD_PIN_BATCH_BPF2SOCKS_DUAL_STACK,
};

struct asteriskd_address_set {
    int family;
    char values[ASTERISKD_MAX_ADDRESSES][64];
    size_t count;
};

struct asteriskd_interface_address {
    char interface_name[ASTERISKD_MAX_INTERFACE_NAME];
    char address[64U];
};
#define ASTERISKD_ADDRESS_IPV4 4
#define ASTERISKD_ADDRESS_IPV6 6
#define ASTERISKD_BPF_MAP_TYPE_LPM_TRIE 11U
#define ASTERISKD_BPF_MAP_TYPE_HASH 1U
#define ASTERISKD_BPF_PROGRAM_TYPE_SOCKET_FILTER 1U
#define ASTERISKD_BPF_PROGRAM_TYPE_SCHED_CLS 3U
#define ASTERISKD_BPF_MAP_FLAG_NO_PREALLOC 1U
#define ASTERISKD_BPF_LOCAL_MAP_MAX_ENTRIES 512U
#define ASTERISKD_MATCHER_UID_MAP_MAX_ENTRIES 8192U
#define ASTERISKD_MATCHER_DIRECT_MAP_MAX_ENTRIES 32768U
#define ASTERISKD_BPF_PROGRAM_TAG_SIZE 8U
#define ASTERISKD_BPF_PROGRAM_MAX_MAPS 16U

struct asteriskd_bpf_map_info {
    uint64_t object_id;
    uint32_t type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_entries;
    uint32_t flags;
};

struct asteriskd_bpf_backend;
int asteriskd_bpf_local_map_reconcile(
    const struct asteriskd_bpf_backend *, const char *, uint64_t,
    const struct asteriskd_address_set *, char *, size_t);

struct asteriskd_bpf_program_info {
    uint64_t object_id;
    uint32_t type;
    char name[ASTERISKD_MAX_INTERFACE_NAME];
    unsigned char tag[ASTERISKD_BPF_PROGRAM_TAG_SIZE];
    uint32_t map_ids[ASTERISKD_BPF_PROGRAM_MAX_MAPS];
    size_t map_count;
};

struct asteriskd_bpf_backend {
    void *context;
    int (*open_pinned)(void *, const char *, int *);
    int (*update)(void *, int, const void *, size_t, const void *, size_t);
    int (*delete_key)(void *, int, const void *, size_t);
    int (*program_info)(void *, int, struct asteriskd_bpf_program_info *);
    int (*open_map)(void *, uint32_t, int *);
    int (*map_info)(void *, int, struct asteriskd_bpf_map_info *);
    int (*map_next)(void *, int, const void *, size_t, void *, bool *);
    int (*map_lookup)(void *, int, const void *, size_t, void *, size_t, bool *);
    int (*close)(void *, int);
};

struct asteriskd_matcher_verified_pin {
    enum asteriskd_pin_id pin_id;
    uint64_t object_id;
    unsigned char tag[ASTERISKD_BPF_PROGRAM_TAG_SIZE];
};

struct asteriskd_matcher_verification {
    struct asteriskd_matcher_verified_pin pins[5U];
    size_t pin_count;
};

int asteriskd_matcher_verify(
    const struct asteriskd_config *, const struct asteriskd_matcher_pin_plan *,
    const struct asteriskd_bpf_backend *, struct asteriskd_matcher_verification *,
    char *, size_t);

struct asteriskd_b2s_pin_expectation {
    enum asteriskd_pin_id pin_id;
    char path[ASTERISKD_MAX_PATH];
    bool program;
    char program_name[ASTERISKD_MAX_INTERFACE_NAME];
};

struct asteriskd_b2s_pin_plan {
    struct asteriskd_b2s_pin_expectation pins[4U];
    size_t pin_count;
};

struct asteriskd_b2s_verified_pin {
    enum asteriskd_pin_id pin_id;
    uint64_t object_id;
    unsigned char tag[ASTERISKD_BPF_PROGRAM_TAG_SIZE];
};

struct asteriskd_b2s_verification {
    struct asteriskd_b2s_verified_pin pins[4U];
    size_t pin_count;
};

int asteriskd_b2s_pin_plan_build(
    const struct asteriskd_config *, struct asteriskd_b2s_pin_plan *);
const char *asteriskd_b2s_tc_filter_attachment_name(enum asteriskd_program_id);
int asteriskd_b2s_pin_records_build(
    const struct asteriskd_b2s_pin_plan *, struct asteriskd_resource_operation *,
    size_t, size_t *);

struct asteriskd_bpf_pin_ownership_backend {
    void *context;
    int (*probe)(void *, const char *, bool *, uint64_t *);
    int (*unlink_exact)(void *, const char *);
};

int asteriskd_matcher_pin_preflight(
    const struct asteriskd_matcher_pin_plan *,
    const struct asteriskd_bpf_pin_ownership_backend *, char *, size_t);
int asteriskd_b2s_pin_preflight(
    const struct asteriskd_b2s_pin_plan *,
    const struct asteriskd_bpf_pin_ownership_backend *, char *, size_t);
int asteriskd_b2s_verify_residue(
    const struct asteriskd_config *, const struct asteriskd_b2s_pin_plan *,
    const struct asteriskd_bpf_backend *,
    const struct asteriskd_bpf_pin_ownership_backend *,
    struct asteriskd_b2s_verification *, char *, size_t);
const struct asteriskd_bpf_pin_ownership_backend *
    asteriskd_system_bpf_pin_ownership_backend(void);
int asteriskd_b2s_verify(
    const struct asteriskd_config *, const struct asteriskd_b2s_pin_plan *,
    const struct asteriskd_bpf_backend *, struct asteriskd_b2s_verification *,
    char *, size_t);
const struct asteriskd_bpf_backend *asteriskd_system_bpf_backend(void);

#endif
