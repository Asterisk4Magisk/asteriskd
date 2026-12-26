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
    RAPID_WAKE_MS = 1000,
    RECENT_TRAFFIC_MS = 3000,
    TRANSITION_MS = 500,
    WATCHDOG_SECONDS = 15 * 60,
    MAX_CORE_FDS = 4096,
};

enum scan_result { SCAN_READY, SCAN_BUSY, SCAN_SKIP, SCAN_RETRY, SCAN_UNAVAILABLE };

static const int cooldown_ms[] = {FREEZE_GRACE_MS, FREEZE_GRACE_MS, 15000, 30000, 60000};

static enum scan_result system_sleep_watch_input(int fd, int epoll_fd) {
    if (epoll_fd < 0) {
        // Skip already readable sockets, including a persistent EOF. An event
        // arriving after the snapshot is a real wakeup, even if it is immediate.
        struct pollfd pending = {.fd = fd, .events = POLLIN | POLLRDHUP};
        int ready = poll(&pending, 1, 0);
        if (ready < 0) return errno == EINTR ? SCAN_RETRY : SCAN_SKIP;
        if (ready > 0) return pending.revents == POLLIN ? SCAN_BUSY : SCAN_SKIP;
    } else {
        struct epoll_event event = {.events = EPOLLIN | EPOLLERR | EPOLLRDHUP};
        if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &event) && errno != EEXIST)
            return SCAN_UNAVAILABLE;
    }
    return SCAN_READY;
}

static enum scan_result system_sleep_inspect_socket(
    int fd, int epoll_fd, unsigned *watched, enum asteriskd_mode mode) {
    int domain;
    socklen_t size = sizeof(domain);
    if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &size))
        return errno == ENOTSOCK || errno == EINTR ? SCAN_RETRY : SCAN_SKIP;
    bool netlink = domain == AF_NETLINK && asteriskd_mode_core_managed(mode);
    if (domain != AF_INET && domain != AF_INET6 && !netlink) return SCAN_READY;
    int protocol;
    size = sizeof(protocol);
    if (getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &size)) return SCAN_SKIP;
    if (netlink) {
        // Auto-redirect may queue a packet before it reaches the TUN. Core-managed
        // routes and TC attachments also need their interface notifications.
        if (mode == ASTERISKD_MODE_TUN && protocol == NETLINK_NETFILTER)
            return system_sleep_watch_input(fd, epoll_fd);
        if (protocol != NETLINK_ROUTE) return SCAN_READY;
        struct sockaddr_nl address = {0};
        size = sizeof(address);
        if (getsockname(fd, (struct sockaddr *)&address, &size)) return SCAN_SKIP;
        // Ignore request/reply sockets. Never drain the core's multicast queue.
        return address.nl_groups ? system_sleep_watch_input(fd, epoll_fd) : SCAN_READY;
    }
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
    const struct asteriskd_system_supervisor *system, int epoll_fd, const char **reason) {
#if defined(__NR_pidfd_getfd)
    const struct asteriskd_child_process *core = &system->core_process;
    const struct asteriskd_config *config = &system->loaded_config.config;
    bool tun = config->mode == ASTERISKD_MODE_TUN, has_tun = false;
    if (!core->owns_pidfd) {
        *reason = "pidfd unavailable";
        return SCAN_UNAVAILABLE;
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/fd", core->pid);
    DIR *dir = opendir(path);
    if (!dir) {
        *reason = "Cannot open core file descriptor directory";
        return SCAN_UNAVAILABLE;
    }
    unsigned watched = 0, total = 0;
    enum scan_result result = SCAN_SKIP;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            if (!errno && (tun ? has_tun : watched != 0))
                result = SCAN_READY;
            else if (errno == EINTR)
                result = SCAN_RETRY;
            break;
        }
        if (entry->d_name[0] == '.') continue;
        if (++total > MAX_CORE_FDS) break;
        char link[32];
        ssize_t n = readlinkat(dirfd(dir), entry->d_name, link, sizeof(link) - 1);
        if (n < 0) {
            if (errno == ENOENT || errno == EINTR) result = SCAN_RETRY;
            break;
        }
        link[n] = '\0';
        bool device = tun && (!strcmp(link, "/dev/tun") || !strcmp(link, "/dev/net/tun"));
        if (!device && strncmp(link, "socket:[", 8)) continue;
        int fd = (int)syscall(__NR_pidfd_getfd, core->pidfd, atoi(entry->d_name), 0);
        if (fd < 0) {
            if (errno == ENOSYS || errno == EPERM || errno == EACCES) {
                *reason = errno == ENOSYS ? "pidfd_getfd unsupported" : "pidfd_getfd denied";
                result = SCAN_UNAVAILABLE;
            } else if (errno == EBADF || errno == EINTR) {
                result = SCAN_RETRY;
            }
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
            socket_result = system_sleep_inspect_socket(fd, epoll_fd, &watched, config->mode);
        }
        close(fd);
        if (socket_result != SCAN_READY) {
            if (socket_result == SCAN_UNAVAILABLE)
                *reason = device ? "Cannot monitor TUN queue" : "Cannot monitor core socket";
            result = socket_result;
            break;
        }
    }
    closedir(dir);
    return result;
#else
    (void)system;
    (void)epoll_fd;
    *reason = "pidfd_getfd unsupported";
    return SCAN_UNAVAILABLE;
#endif
}

// Count time in system suspend as well as time on CPU. Scheduling still uses
// the reactor's monotonic deadlines and never wakes the device.
static int64_t system_sleep_boottime_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_BOOTTIME, &ts)) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void system_sleep_drop_watches(struct system_deep_sleep *sleep) {
    if (sleep->frozen) {
        if (sleep->frozen_since) {
            int64_t elapsed = system_sleep_boottime_ms() - sleep->frozen_since;
            if (elapsed >= 0) sleep->frozen_ms += elapsed;
            if (elapsed < 0 || elapsed >= RAPID_WAKE_MS)
                sleep->rapid_wakes = 0;
            else if (sleep->rapid_wakes + 1 < sizeof(cooldown_ms) / sizeof(cooldown_ms[0]))
                ++sleep->rapid_wakes;
            sleep->frozen_since = 0;
        }
        close(sleep->epoll_fd);
        if (sleep->timer_fd >= 0) close(sleep->timer_fd);
    }
    sleep->frozen = false;
    sleep->wake = false;
}

// Keep millisecond precision for short freezes and whole seconds from one minute on.
static void system_sleep_duration(char *out, size_t size, int64_t ms) {
    int64_t seconds = ms / 1000;
    int fraction = (int)(ms % 1000);
    if (seconds >= 3600)
        snprintf(out, size, "%" PRId64 "h %" PRId64 "m %" PRId64 "s", seconds / 3600,
            seconds / 60 % 60, seconds % 60);
    else if (seconds >= 60)
        snprintf(out, size, "%" PRId64 "m %" PRId64 "s", seconds / 60, seconds % 60);
    else if (!seconds)
        snprintf(out, size, "%dms", fraction);
    else if (!fraction)
        snprintf(out, size, "%" PRId64 "s", seconds);
    else {
        int digits = 3;
        while (fraction % 10 == 0) {
            fraction /= 10;
            --digits;
        }
        snprintf(out, size, "%" PRId64 ".%0*ds", seconds, digits, fraction);
    }
}

static void system_sleep_summary(
    struct asteriskd_system_supervisor *system, const char *interruption) {
    const struct system_deep_sleep *sleep = &system->sleep;
    if (!sleep->freezes && !sleep->busy && !sleep->skipped && !sleep->transient) return;

    char duration[32] = "", message[256];
    if (sleep->frozen_ms) system_sleep_duration(duration, sizeof(duration), sleep->frozen_ms);
    const char *result = interruption ? "interrupted" : sleep->freezes ? "completed" : "skipped";
    int used = snprintf(message, sizeof(message), "Deep sleep %s%s%s%s%s", result,
        interruption ? " | reason=" : "", interruption ? interruption : "",
        duration[0] ? " | frozen=" : "", duration);
    const struct {
        const char *name;
        unsigned count;
    } counters[] = {
        {"freezes", sleep->freezes},
        {"input_wakes", sleep->input_wakes},
        {"idle_exit_wakes", sleep->idle_wakes},
        {"busy", sleep->busy},
        {"transient", sleep->transient},
        {"skipped", sleep->skipped},
    };
    for (size_t i = 0; i < sizeof(counters) / sizeof(counters[0]); ++i) {
        if (!counters[i].count) continue;
        if (used < 0 || (size_t)used >= sizeof(message)) break;
        int written = snprintf(message + used, sizeof(message) - (size_t)used, " | %s=%u",
            counters[i].name, counters[i].count);
        if (written < 0) return;
        used += written;
    }
    if (asteriskd_supervisor_message_fit(message, sizeof(message), used)) {
        (void)asteriskd_log_line(&system->logger, ASTERISKD_LOG_LEVEL_INFO,
            ASTERISKD_COMPONENT_RUNTIME, ASTERISKD_LOG_EVENT_DIAGNOSTIC, message);
    }
}

// A service pause takes ownership of an already confirmed stop. Shutdown
// keeps resume_before_stop so the normal TERM/CONT sequence still applies.
bool asteriskd_supervisor_sleep_reset(
    struct asteriskd_system_supervisor *system, const char *interruption) {
    struct system_deep_sleep *sleep = &system->sleep;
    bool frozen = sleep->frozen;
    system_sleep_drop_watches(sleep);
    system_sleep_summary(system, interruption);
    *sleep = (struct system_deep_sleep){0};
    return frozen;
}

void asteriskd_supervisor_sleep_disable(
    struct asteriskd_system_supervisor *system, const char *reason) {
    (void)asteriskd_supervisor_sleep_reset(system, "sleep_disabled");
    asteriskd_power_close(system->power);
    system->power = NULL;
    system->loaded_config.config.deep_sleep = false;
    char message[128];
    int written = snprintf(message, sizeof(message), "Deep sleep disabled | %s", reason);
    if (asteriskd_supervisor_message_fit(message, sizeof(message), written)) {
        (void)asteriskd_log_line(&system->logger, ASTERISKD_LOG_LEVEL_WARNING,
            ASTERISKD_COMPONENT_RUNTIME, ASTERISKD_LOG_EVENT_DIAGNOSTIC, message);
    }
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
            epoll_ctl(sleep->epoll_fd, EPOLL_CTL_ADD, sleep->timer_fd, &event))
            return false;
    }
    struct itimerspec limit = {.it_value.tv_sec = WATCHDOG_SECONDS};
    return !timerfd_settime(sleep->timer_fd, 0, &limit, NULL);
}

static int system_sleep_try_freeze(struct asteriskd_system_supervisor *system, int64_t now) {
    struct system_deep_sleep *sleep = &system->sleep;
    const char *reason = "Failed to create epoll instance";
    enum scan_result result = system_sleep_scan_core(system, -1, &reason);
    if (result != SCAN_READY) goto scanned;
    sleep->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (sleep->epoll_fd < 0) goto unavailable;
    if (asteriskd_supervisor_set_child_paused(
            system, &system->core_identity, &system->core_process, true, TRANSITION_MS)) {
        close(sleep->epoll_fd);
        // A stop during confirmation hands resume_before_stop to normal teardown.
        // Keep the power monitor available for the resident supervisor's next cycle.
        if (asteriskd_runtime_lifecycle_stop_requested(system->runtime)) return 0;
        // A timed-out STOP might still be delivered. Cancel it without relying
        // on CLD_CONTINUED when the kernel never reported CLD_STOPPED.
        if (system->core_process.resume_before_stop) {
            struct asteriskd_stop_backend *backend = &system->stop_backend;
            if (backend->signal_group(backend->context, &system->core_identity, SIGCONT)) return -1;
            system->core_process.resume_before_stop = false;
        }
        reason = "Core suspension not confirmed";
        goto unavailable;
    }
    sleep->frozen = true;
    sleep->timer_fd = -1;
    reason = "Failed to initialize watchdog";
    result = system_sleep_scan_core(system, sleep->epoll_fd, &reason);
    if (result == SCAN_READY && system_sleep_arm_watchdog(sleep)) {
        sleep->frozen_since = system_sleep_boottime_ms();
        ++sleep->freezes;
        sleep->retries = 0;
        return 0;
    }
    if (system_sleep_thaw(system)) return -1;

scanned:
    if (result == SCAN_SKIP) {
        ++sleep->skipped;
        return 0;
    }
    if (result == SCAN_BUSY || result == SCAN_RETRY) {
        // A successful freeze resets the retry budget. Persistent load cannot
        // turn a single idle notification into an unbounded scan loop.
        static const int retry_ms[] = {5000, 10000, 30000, 60000, 120000};
        if (result == SCAN_BUSY)
            ++sleep->busy;
        else
            ++sleep->transient;
        if (sleep->retries < sizeof(retry_ms) / sizeof(retry_ms[0]))
            sleep->freeze_at = now + retry_ms[sleep->retries++];
        return 0;
    }
unavailable:
    asteriskd_supervisor_sleep_disable(system, reason);
    return 0;
}

static bool system_sleep_check_power(struct asteriskd_system_supervisor *system, int64_t now) {
    if (system->power_failed || asteriskd_power_dead(system->power)) return false;
    if (asteriskd_power_changed(system->power) && !system->sleep.query_at)
        system->sleep.query_at = now + POLICY_SETTLE_MS;
    return true;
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
    const char *reason = "Failed to check wake events";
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
            ++sleep->input_wakes;
            sleep->freeze_at = now + cooldown_ms[sleep->rapid_wakes];
        }
    }
    reason = "Power monitor unavailable";
    if (!system_sleep_check_power(system, now)) goto unavailable;
    bool due = sleep->freeze_at && now >= sleep->freeze_at;
    if (!sleep->initialized || guard || due || (sleep->query_at && now >= sleep->query_at)) {
        bool idle;
        sleep->query_at = 0;
        if (!asteriskd_power_idle(system->power, &idle)) {
            reason = "Failed to query idle state";
            goto unavailable;
        }
        if (!idle) {
            if (sleep->frozen) {
                if (system_sleep_thaw(system)) return -1;
                ++sleep->idle_wakes;
            }
            if (sleep->idle) (void)asteriskd_supervisor_sleep_reset(system, NULL);
        } else if (guard) {
            if (!system_sleep_arm_watchdog(sleep)) {
                reason = "Failed to rearm watchdog";
                goto unavailable;
            }
        } else if (!sleep->idle) {
            sleep->retries = 0;
            sleep->freeze_at = now + FREEZE_GRACE_MS;
        } else if (due && !system->service_pause_requested && !system->stop_requested) {
            sleep->freeze_at = 0;
            if (system_sleep_try_freeze(system, now)) return -1;
            if (!system->power) return 0;
        }
        sleep->initialized = true;
        sleep->idle = idle;
        // An idle query or child transition may have dispatched more Binder events.
        if (!system_sleep_check_power(system, now)) goto unavailable;
    }
    asteriskd_deadline_min(timeout,
        &(struct asteriskd_deadline){
            .armed = sleep->query_at != 0, .monotonic_milliseconds = sleep->query_at});
    asteriskd_deadline_min(timeout,
        &(struct asteriskd_deadline){
            .armed = sleep->freeze_at != 0, .monotonic_milliseconds = sleep->freeze_at});
    return 0;

unavailable:
    if (sleep->frozen && system_sleep_thaw(system)) return -1;
    asteriskd_supervisor_sleep_disable(system, reason);
    return 0;
}
#endif
