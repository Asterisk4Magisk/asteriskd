// Copyright 2026, AsteriskAPP contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_NETWORK_NETLINK_H
#define ASTERISKD_NETWORK_NETLINK_H

#include <errno.h>
#include <stdint.h>
#include <string.h>

#define ASTERISKD_NLMSG_ERROR 2U
#define ASTERISKD_NLMSG_DONE 3U
#define ASTERISKD_NLMSG_OVERRUN 4U
#define ASTERISKD_NLM_F_DUMP_INTR 0x10U

// Common wire format, also used by the portable network backend. Only a
// successful DONE completes a dump. A zero-error ACK is not a terminator.
static inline int asteriskd_netlink_dump_result(uint16_t type, uint16_t flags,
    const void *payload, size_t size) {
    if (flags & ASTERISKD_NLM_F_DUMP_INTR) return -EAGAIN;
    if (type == ASTERISKD_NLMSG_OVERRUN) return -ENOBUFS;
    if (type != ASTERISKD_NLMSG_DONE && type != ASTERISKD_NLMSG_ERROR) return 0;
    // NLMSG_ERROR includes the original 16-byte request header after the errno.
    if ((type == ASTERISKD_NLMSG_ERROR && size < sizeof(int32_t) + 16U) ||
        (size && size < sizeof(int32_t))) return -EPROTO;
    int32_t result = 0;
    if (size) memcpy(&result, payload, sizeof(result));
    if (result) return result < 0 && result >= -4095 ? result : -EPROTO;
    return type == ASTERISKD_NLMSG_DONE ? 1 : 0;
}

#if defined(__linux__) || defined(__ANDROID__)
#include <linux/netlink.h>
#include <sys/socket.h>

static inline ssize_t asteriskd_netlink_receive(int fd, void *bytes, size_t capacity, int flags) {
    struct iovec vector = { .iov_base = bytes, .iov_len = capacity };
    struct msghdr message;
    memset(&message, 0, sizeof(message));
    message.msg_iov = &vector;
    message.msg_iovlen = 1U;
    ssize_t count;
    do {
        count = recvmsg(fd, &message, flags);
    } while (count < 0 && errno == EINTR && !(flags & MSG_DONTWAIT));
    if (count == 0) errno = EIO;
    if (count <= 0) return -1;
    if ((message.msg_flags & MSG_TRUNC) != 0) {
        errno = ENOBUFS;
        return -1;
    }
    return count;
}

static inline int asteriskd_netlink_dump_status(const struct nlmsghdr *header) {
    int result = asteriskd_netlink_dump_result(header->nlmsg_type, header->nlmsg_flags,
        NLMSG_DATA(header), header->nlmsg_len - NLMSG_HDRLEN);
    if (result >= 0) return result;
    errno = -result;
    return -1;
}
#endif

#endif
