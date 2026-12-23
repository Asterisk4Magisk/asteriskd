// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_NETWORK_NETD_H
#define ASTERISKD_NETWORK_NETD_H

#include "network/network.h"

/* netd RouteController table numbering and Fwmark layout. */
#define ASTERISKD_NETD_DEFAULT_PRIORITY 31000U
#define ASTERISKD_NETD_TABLE_OFFSET 1000U
#define ASTERISKD_NETD_LOCAL_TABLE_OFFSET 1000000000U
#define ASTERISKD_NETD_FWMARK_NET_ID UINT32_C(0x0000ffff)
#define ASTERISKD_NETD_FWMARK_EXPLICIT UINT32_C(0x00010000)
#define ASTERISKD_NETD_FWMARK_NETWORK_MASK UINT32_C(0x0001ffff)
#define ASTERISKD_NETD_FWMARK_PERMISSION UINT32_C(0x000c0000)

static inline uint32_t asteriskd_root_egress_groups(const struct asteriskd_config *config) {
    return config->enable_ipv6 && !config->disable_system_ipv6
        ? ASTERISKD_NETWORK_RULE_GROUPS : ASTERISKD_NETWORK_GROUP_IPV4_RULE;
}

// Allow one debounced retry, then wait for a real uplink change.
#define ASTERISKD_IPV6_FAILURE_LIMIT 2U
void asteriskd_network_schedule_ipv6(struct asteriskd_network_runtime *, uint64_t);

// 2001:db8:a57e:7269::<ifindex>/128, in network byte order.
static inline void asteriskd_ipv6_source(uint32_t index, unsigned char address[16]) {
    static const unsigned char prefix[12] = {0x20, 0x01, 0x0d, 0xb8, 0xa5, 0x7e, 0x72, 0x69};
    for (unsigned i = 0; i < 12; ++i) address[i] = prefix[i];
    for (unsigned i = 0; i < 4; ++i) address[15 - i] = (unsigned char)(index >> (8 * i));
}

enum netd_rule_kind {
    NETD_RULE_IGNORED,
    NETD_RULE_OUTPUT,
    NETD_RULE_UNRESTRICTED,
    NETD_RULE_RESTRICTED,
};

struct netd_rule {
    enum netd_rule_kind kind;
    uint8_t family;
    uint8_t protocol;
    uint32_t table;
    /* Priority identifies a rule but never determines whether its network is data. */
    uint32_t priority;
    uint32_t fwmark;
    uint32_t fwmask;
    uint32_t uid_start;
    uint32_t uid_end;
    uint32_t attributes_present;
    uint8_t destination_prefix;
    uint8_t source_prefix;
    uint8_t tos;
    bool other_selectors;
    bool uid_range;
    unsigned char destination[16U];
    unsigned char source[16U];
    char interface_name[ASTERISKD_MAX_INTERFACE_NAME];
    char input_interface_name[ASTERISKD_MAX_INTERFACE_NAME];
};

int asteriskd_netd_parse_rule(const unsigned char *, size_t, struct netd_rule *);
int asteriskd_netd_track_uplink(struct asteriskd_network_runtime *, const struct netd_rule *);
uint32_t asteriskd_netd_uplink(struct asteriskd_network_runtime *, uint32_t *net_id);

#endif
