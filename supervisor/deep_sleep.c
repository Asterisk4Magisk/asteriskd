// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0
#include "supervisor/supervisor.h"

#if defined(__linux__) || defined(__ANDROID__)
#include <netinet/tcp.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <sys/epoll.h>

enum {
    POLICY_SETTLE_MS = 55,
    FREEZE_GRACE_MS = 5000,
    MAX_FREEZE_RETRIES = 2,
    RECENT_TRAFFIC_MS = 3000,
    TRANSITION_MS = 500,
    WATCHDOG_SECONDS = 15 * 60,
    MAX_CORE_FDS = 4096,
};

enum scan_result { SCAN_READY, SCAN_BUSY, SCAN_SKIP, SCAN_UNAVAILABLE };

static enum scan_result system_sleep_watch_input(int fd, int epoll_fd) {
    if (epoll_fd < 0) {
        // Skip already readable sockets, including a persistent EOF. An event
        // arriving after the snapshot is a real wakeup, even if it is immediate.
        struct pollfd pending = {.fd = fd, .events = POLLIN | POLLRDHUP};
        if (poll(&pending, 1, 0) != 0)
            return pending.revents == POLLIN ? SCAN_BUSY : SCAN_SKIP;
    } else {
        struct epoll_event event = {.events = EPOLLIN | EPOLLERR | EPOLLRDHUP};
        if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &event) && errno != EEXIST)
            return SCAN_UNAVAILABLE;
    }
    return SCAN_READY;
}

static enum scan_result system_sleep_inspect_socket(
    int fd, int epoll_fd, unsigned *watched, bool tun) {
    int domain;
    socklen_t size = sizeof(domain);
    if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &size)) return SCAN_SKIP;
    bool netlink = tun && domain == AF_NETLINK;
    if (domain != AF_INET && domain != AF_INET6 && !netlink) return SCAN_READY;
    int protocol;
    size = sizeof(protocol);
    if (getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &size)) return SCAN_SKIP;
    // Auto-redirect can queue the first packet to the core before it reaches
    // the TUN. Observe its existing netfilter socket without reading the queue.
    if (netlink)
        return protocol == NETLINK_NETFILTER ? system_sleep_watch_input(fd, epoll_fd) : SCAN_READY;
    if (protocol == IPPROTO_TCP) {
        struct tcp_info info = {0};
        size = sizeof(info);
        if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &size)) return SCAN_SKIP;
        // Let the running core finish handshakes and outstanding writes.
        if (info.tcpi_state != TCP_LISTEN &&
            (info.tcpi_state != TCP_ESTABLISHED || info.tcpi_unacked ||
                info.tcpi_last_data_sent < RECENT_TRAFFIC_MS ||
                info.tcpi_last_data_recv < RECENT_TRAFFIC_MS))
            return SCAN_BUSY;
    }
    ++*watched;
    return system_sleep_watch_input(fd, epoll_fd);
}

// First check activity and access while running. Repeat after CLD_STOPPED to
// cover sockets opened during the first scan. epoll retains the watch while
// the original open file description is alive. No data is read or duplicated.
static enum scan_result system_sleep_scan_core(
    const struct asteriskd_system_supervisor *system, int epoll_fd) {
#if defined(__NR_pidfd_getfd)
    const struct asteriskd_child_process *core = &system->core_process;
    const struct asteriskd_config *config = &system->loaded_config.config;
    bool tun = config->mode == ASTERISKD_MODE_TUN, has_tun = false;
    if (!core->owns_pidfd) return SCAN_UNAVAILABLE;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/fd", core->pid);
    DIR *dir = opendir(path);
    if (!dir) return SCAN_UNAVAILABLE;
    unsigned watched = 0, total = 0;
    enum scan_result result = SCAN_SKIP;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            if (!errno && (tun ? has_tun : watched != 0)) result = SCAN_READY;
            break;
        }
        if (entry->d_name[0] == '.') continue;
        if (++total > MAX_CORE_FDS) break;
        char link[32];
        ssize_t n = readlinkat(dirfd(dir), entry->d_name, link, sizeof(link) - 1);
        if (n < 0) break;
        link[n] = '\0';
        bool device = tun && (!strcmp(link, "/dev/tun") || !strcmp(link, "/dev/net/tun"));
        if (!device && strncmp(link, "socket:[", 8)) continue;
        int fd = (int)syscall(__NR_pidfd_getfd, core->pidfd, atoi(entry->d_name), 0);
        if (fd < 0) {
            if (errno == ENOSYS || errno == EPERM || errno == EACCES) result = SCAN_UNAVAILABLE;
            break;
        }
        enum scan_result socket_result;
        if (device) {
            // Every queue of the configured TUN must be watched before sleeping.
            struct ifreq request = {0};
            has_tun = ioctl(fd, TUNGETIFF, &request) == 0 &&
                !strncmp(request.ifr_name, config->tunnel_name, IFNAMSIZ);
            socket_result = has_tun ? system_sleep_watch_input(fd, epoll_fd) : SCAN_UNAVAILABLE;
        } else {
            socket_result = system_sleep_inspect_socket(fd, epoll_fd, &watched, tun);
        }
        close(fd);
        if (socket_result != SCAN_READY) {
            result = socket_result;
            break;
        }
    }
    closedir(dir);
    return result;
#else
    (void)system;
    (void)epoll_fd;
    return SCAN_UNAVAILABLE;
#endif
}

static void system_sleep_drop_watches(struct system_deep_sleep *sleep) {
    if (sleep->frozen) {
        close(sleep->epoll_fd);
        if (sleep->timer_fd >= 0) close(sleep->timer_fd);
    }
    sleep->frozen = false;
    sleep->wake = false;
}

// A service pause takes ownership of an already confirmed stop. Shutdown
// keeps resume_before_stop so the normal TERM/CONT sequence still applies.
bool asteriskd_supervisor_sleep_reset(struct asteriskd_system_supervisor *system) {
    bool frozen = system->sleep.frozen;
    system_sleep_drop_watches(&system->sleep);
    system->sleep = (struct system_deep_sleep){0};
    return frozen;
}

void asteriskd_supervisor_sleep_disable(struct asteriskd_system_supervisor *system) {
    asteriskd_power_close(system->power);
    system->power = NULL;
    system->loaded_config.config.deep_sleep = false;
    (void)asteriskd_log_line(&system->logger, ASTERISKD_LOG_LEVEL_WARNING,
        ASTERISKD_COMPONENT_RUNTIME, ASTERISKD_LOG_EVENT_DIAGNOSTIC,
        "deep sleep unavailable, continuing without core suspension");
}

static int system_sleep_thaw(struct asteriskd_system_supervisor *system) {
    system_sleep_drop_watches(&system->sleep);
    if (system->core_reaped || asteriskd_runtime_lifecycle_stop_requested(system->runtime))
        return 0;
    return asteriskd_supervisor_set_child_paused(
        system, &system->core_identity, &system->core_process, false, TRANSITION_MS);
}

static bool system_sleep_arm_watchdog(struct system_deep_sleep *sleep) {
    // A one-shot, non-waking guard against missed platform callbacks.
    if (sleep->timer_fd < 0) {
        sleep->timer_fd = timerfd_create(CLOCK_BOOTTIME, TFD_CLOEXEC | TFD_NONBLOCK);
        struct epoll_event event = {.events = EPOLLIN};
        if (sleep->timer_fd < 0 ||
            epoll_ctl(sleep->epoll_fd, EPOLL_CTL_ADD, sleep->timer_fd, &event)) return false;
    }
    struct itimerspec limit = {.it_value.tv_sec = WATCHDOG_SECONDS};
    return !timerfd_settime(sleep->timer_fd, 0, &limit, NULL);
}

static int system_sleep_try_freeze(struct asteriskd_system_supervisor *system, int64_t now) {
    struct system_deep_sleep *sleep = &system->sleep;
    enum scan_result result = system_sleep_scan_core(system, -1);
    if (result != SCAN_READY) goto scanned;
    sleep->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (sleep->epoll_fd < 0) goto unavailable;
    if (asteriskd_supervisor_set_child_paused(
            system, &system->core_identity, &system->core_process, true, TRANSITION_MS)) {
        close(sleep->epoll_fd);
        // A timed-out STOP might still be delivered. Cancel it without relying
        // on CLD_CONTINUED when the kernel never reported CLD_STOPPED.
        if (!asteriskd_runtime_lifecycle_stop_requested(system->runtime) &&
            system->core_process.resume_before_stop) {
            struct asteriskd_stop_backend *backend = &system->stop_backend;
            if (backend->signal_group(backend->context, &system->core_identity, SIGCONT)) return -1;
            system->core_process.resume_before_stop = false;
        }
        goto unavailable;
    }
    sleep->frozen = true;
    sleep->timer_fd = -1;
    result = system_sleep_scan_core(system, sleep->epoll_fd);
    if (result == SCAN_READY && system_sleep_arm_watchdog(sleep)) {
        sleep->retries = 0;
        return 0;
    }
    if (system_sleep_thaw(system)) return -1;

scanned:
    if (result == SCAN_SKIP) return 0;
    if (result == SCAN_BUSY) {
        if (sleep->retries < MAX_FREEZE_RETRIES) {
            ++sleep->retries;
            sleep->freeze_at = now + FREEZE_GRACE_MS;
        }
        return 0;
    }
unavailable:
    asteriskd_supervisor_sleep_disable(system);
    return 0;
}

// Only entered at the outer running boundary. Nested reactor waits may record
// hints or wakeups but can never change the ownership of a stopped core.
int asteriskd_supervisor_sleep_update(
    struct asteriskd_system_supervisor *system, struct asteriskd_deadline *timeout) {
    struct system_deep_sleep *sleep = &system->sleep;
    if (!system->power) return 0;
    int64_t now;
    if (asteriskd_supervisor_runtime_clock(system, &now)) return -1;
    bool guard = false;
    if (sleep->wake) {
        sleep->wake = false;
        uint64_t expired;
        if (read(sleep->timer_fd, &expired, sizeof(expired)) == sizeof(expired)) {
            // After draining the timer, any remaining input takes priority.
            struct epoll_event input;
            int ready = epoll_wait(sleep->epoll_fd, &input, 1, 0);
            if (ready < 0) goto unavailable;
            guard = ready == 0;
        }
        if (!guard) {
            if (system_sleep_thaw(system)) return -1;
            sleep->freeze_at = now + FREEZE_GRACE_MS;
        }
    }
    if (system->power_failed || asteriskd_power_dead(system->power)) goto unavailable;
    if (asteriskd_power_changed(system->power) && !sleep->query_at)
        sleep->query_at = now + POLICY_SETTLE_MS;
    bool due = sleep->freeze_at && now >= sleep->freeze_at;
    if (!sleep->initialized || guard || due || (sleep->query_at && now >= sleep->query_at)) {
        bool idle;
        sleep->query_at = 0;
        if (!asteriskd_power_idle(system->power, &idle)) goto unavailable;
        sleep->initialized = true;
        if (!idle) {
            sleep->freeze_at = 0;
            if (sleep->frozen && system_sleep_thaw(system)) return -1;
        } else if (guard) {
            if (!system_sleep_arm_watchdog(sleep)) goto unavailable;
        } else if (!sleep->idle) {
            sleep->retries = 0;
            sleep->freeze_at = now + FREEZE_GRACE_MS;
        } else if (due && !system->service_pause_requested && !system->stop_requested) {
            sleep->freeze_at = 0;
            if (system_sleep_try_freeze(system, now)) return -1;
        }
        sleep->idle = idle;
    }
    if (asteriskd_power_dead(system->power)) goto unavailable;
    if (system->power && asteriskd_power_changed(system->power) && !sleep->query_at)
        sleep->query_at = now + POLICY_SETTLE_MS;
    asteriskd_deadline_min(timeout,
        &(struct asteriskd_deadline){
            .armed = sleep->query_at != 0, .monotonic_milliseconds = sleep->query_at});
    asteriskd_deadline_min(timeout,
        &(struct asteriskd_deadline){
            .armed = sleep->freeze_at != 0, .monotonic_milliseconds = sleep->freeze_at});
    return 0;

unavailable:
    if (sleep->frozen && system_sleep_thaw(system)) return -1;
    asteriskd_supervisor_sleep_disable(system);
    return 0;
}
#endif
