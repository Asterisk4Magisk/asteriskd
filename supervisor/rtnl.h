// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_SUPERVISOR_RTNL_H
#define ASTERISKD_SUPERVISOR_RTNL_H

#include "supervisor/supervisor.h"

#include <linux/fib_rules.h>

#define RTNL_REQUEST_ATTRIBUTES 256U

struct rtnl_request {
    struct nlmsghdr header;
    union {
        struct rtmsg route;
        struct ifaddrmsg address;
        struct fib_rule_hdr rule;
        struct rtgenmsg generic;
        struct tcmsg filter;
    } body;
    unsigned char attributes[RTNL_REQUEST_ATTRIBUTES];
};

struct rtnl_route_entry {
    const struct rtmsg *header;
    uint32_t table;
    const unsigned char *destination;
    const unsigned char *gateway;
    const unsigned char *preferred_source;
    bool has_oif;
    uint32_t oif;
    bool has_priority;
    uint32_t priority;
    bool has_preference;
    unsigned char preference;
    bool unknown;
};

typedef int (*rtnl_message_callback)(const struct nlmsghdr *, void *);

typedef void (*rtnl_dump_reset)(void *);

struct rtnl_socket {
    int fd;
    int64_t deadline_ms;
};

struct rtnl_socket rtnl_open(int budget_ms);
int rtnl_attribute_add(struct rtnl_request *request, uint16_t type,
    const void *data, size_t length);
int rtnl_attribute_u32(struct rtnl_request *request, uint16_t type, uint32_t value);
int rtnl_transact(struct rtnl_socket sock, struct nlmsghdr *request,
    rtnl_message_callback callback, void *context);
int rtnl_dump(struct rtnl_socket sock, uint16_t type, int family,
    rtnl_message_callback callback, rtnl_dump_reset reset, void *context);
int rtnl_route_parse(const struct nlmsghdr *message, struct rtnl_route_entry *entry);

#endif
