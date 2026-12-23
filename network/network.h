// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_NETWORK_NETWORK_H
#define ASTERISKD_NETWORK_NETWORK_H

#include "resources/resources.h"

#define ASTERISKD_MAX_NETWORK_EVENTS 16U
#define ASTERISKD_MAX_NETWORK_KNOWN_ADDRESSES 128U
#define ASTERISKD_SYNC_DEBOUNCE_MILLIS 1500

struct asteriskd_network_effect_request {
    /* A best-effort tether check is independent of the IPv6 sysctl journal. */
    bool clear_tether;
    union {
        char tether_interface[ASTERISKD_MAX_INTERFACE_NAME];
        struct asteriskd_sysctl_resource sysctl;
    };
    /* Restore the journaled original value instead of applying the effect. */
    bool restore;
};

struct asteriskd_network_effect_sink {
    int (*dispatch)(void *, const struct asteriskd_network_effect_request *,
        char *, size_t);
    void *context;
};
#define ASTERISKD_NETWORK_GROUP_LINK UINT32_C(0x00000001)
#define ASTERISKD_NETWORK_GROUP_TC UINT32_C(0x00000008)
#define ASTERISKD_NETWORK_GROUP_IPV4_ADDRESS UINT32_C(0x00000010)
#define ASTERISKD_NETWORK_GROUP_IPV4_RULE UINT32_C(0x00000080)
#define ASTERISKD_NETWORK_GROUP_IPV6_ADDRESS UINT32_C(0x00000100)
#define ASTERISKD_NETWORK_GROUP_IPV6_ROUTE UINT32_C(0x00000400)
#define ASTERISKD_NETWORK_GROUP_IPV6_RULE UINT32_C(0x00040000)
#define ASTERISKD_NETWORK_RULE_GROUPS \
    (ASTERISKD_NETWORK_GROUP_IPV4_RULE | ASTERISKD_NETWORK_GROUP_IPV6_RULE)
#define ASTERISKD_NETWORK_RECEIVE_BUFFER_SIZE (1024U * 1024U)
#define ASTERISKD_NETWORK_SOCKET_RAW UINT32_C(0x1)
#define ASTERISKD_NETWORK_SOCKET_NONBLOCK UINT32_C(0x2)
#define ASTERISKD_NETWORK_SOCKET_CLOEXEC UINT32_C(0x4)

struct asteriskd_network_event;
struct asteriskd_event_batch;
struct asteriskd_netd_rule;

enum asteriskd_network_receive_result {
    ASTERISKD_NETWORK_RECEIVE_DATA,
    ASTERISKD_NETWORK_RECEIVE_AGAIN,
    ASTERISKD_NETWORK_RECEIVE_INTERRUPTED,
    ASTERISKD_NETWORK_RECEIVE_ENOBUFS,
    ASTERISKD_NETWORK_RECEIVE_FATAL,
};

struct asteriskd_network_backend {
    void *context;
    int (*open)(void *, uint32_t, size_t, uint32_t, int *);
    enum asteriskd_network_receive_result (*receive)(
        void *, int, void *, size_t, size_t *, uint32_t *, bool *);
    int (*interface_name)(void *, uint32_t, char *, size_t);
    int (*ipv6_disabled)(void *, const char *, uint32_t, uint8_t *, bool *);
    /* Opens a blocking, time-bounded socket with an IPv6 FIB rule dump in flight. */
    int (*dump_ipv6_rules)(void *, int *);
    int (*close)(void *, int);
};

/* A netd per-interface routing table, learned from its IPv6 FIB rules. */
struct asteriskd_netd_network {
    uint32_t table;
    uint32_t net_id;
    char interface_name[ASTERISKD_MAX_INTERFACE_NAME];
    uint16_t output_rules;
    uint16_t unrestricted_rules;
    uint16_t restricted_rules;
    bool ipv6_guarded;
};

/* A tracked address already reported to reconciliation. */
struct asteriskd_network_known_address {
    uint32_t interface_index;
    int family;
    unsigned char address[16U];
};

struct asteriskd_network_runtime {
    const struct asteriskd_config *config;
    const struct asteriskd_network_backend *backend;
    int fd;
    bool fd_owned;
    bool no_op;
    uint32_t groups;
    struct asteriskd_event_batch *pending_batch_storage;
    bool deadline_present;
    uint64_t deadline_milliseconds;
    bool integrity_loss;
    const struct asteriskd_network_effect_sink *effect_sink;
    /* Coalesce pending sysctls and tether checks separately per interface. */
    struct asteriskd_network_effect_request *immediate_requests;
    size_t immediate_request_count;
    size_t immediate_request_capacity;
    /* Grows with the netd networks seen; overflow marks a failed allocation. */
    struct asteriskd_netd_network *netd_networks;
    size_t netd_network_count;
    size_t netd_network_capacity;
    struct asteriskd_netd_rule *netd_rules;
    bool netd_network_overflow;
    bool ipv6_guard_resync;
    uint32_t root_egress_pending;
    uint64_t root_egress_deadline;
    bool ipv6_fallback;
    unsigned ipv6_failures;
    bool full_reconcile_pending;
    uint32_t default_table;
    struct asteriskd_network_known_address known_addresses[ASTERISKD_MAX_NETWORK_KNOWN_ADDRESSES];
    size_t known_address_count;
};

int asteriskd_network_open(
    const struct asteriskd_config *, const struct asteriskd_network_backend *,
    struct asteriskd_network_runtime *, char *, size_t);
int asteriskd_network_handle(
    struct asteriskd_network_runtime *, uint64_t, char *, size_t);
bool asteriskd_network_next_deadline(
    const struct asteriskd_network_runtime *, uint64_t *);
int asteriskd_network_take_reconcile(
    struct asteriskd_network_runtime *, uint64_t,
    struct asteriskd_event_batch *, bool *);
int asteriskd_network_close(struct asteriskd_network_runtime *);
int asteriskd_network_set_effect_sink(
    struct asteriskd_network_runtime *, const struct asteriskd_network_effect_sink *);
bool asteriskd_network_has_immediate(const struct asteriskd_network_runtime *);
int asteriskd_network_apply_immediate(
    struct asteriskd_network_runtime *, char *, size_t);
/* Rebuilds the netd network set from an IPv6 rule dump and queues guard changes. */
int asteriskd_network_sync_ipv6_guard(struct asteriskd_network_runtime *, char *, size_t);
/* Writes "name:state" pairs (data, restricted, incomplete) for diagnostics. */
void asteriskd_network_describe_ipv6_guard(
    const struct asteriskd_network_runtime *, char *, size_t);
const struct asteriskd_network_backend *asteriskd_system_network_backend(void);

enum asteriskd_event_action {
    ASTERISKD_EVENT_ADDED,
    ASTERISKD_EVENT_REMOVED,
    ASTERISKD_EVENT_UPDATED,
};

struct asteriskd_network_event {
    bool is_address;
    bool fallback_address;
    enum asteriskd_event_action action;
    int family;
    char interface_name[ASTERISKD_MAX_INTERFACE_NAME];
    char address[64];
};

struct asteriskd_event_batch {
    struct asteriskd_network_event events[ASTERISKD_MAX_NETWORK_EVENTS];
    size_t count;
    bool truncated;
};

#endif
