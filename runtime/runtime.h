// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_RUNTIME_RUNTIME_H
#define ASTERISKD_RUNTIME_RUNTIME_H

#include "runtime/control.h"
#include "runtime/lifecycle.h"

#define ASTERISKD_MAX_POLL_SOURCES 64U

enum asteriskd_poll_source_kind {
    ASTERISKD_POLL_SIGNAL,
    ASTERISKD_POLL_CONTROL_LISTENER,
    ASTERISKD_POLL_CONTROL_CLIENT,
    ASTERISKD_POLL_PROCESS_EXEC_ERROR,
    ASTERISKD_POLL_PROCESS_STDOUT,
    ASTERISKD_POLL_PROCESS_STDERR,
    ASTERISKD_POLL_PROCESS_PIDFD,
    ASTERISKD_POLL_NETWORK,
    ASTERISKD_POLL_TC_NETLINK,
    ASTERISKD_POLL_SERVICE_TIMER,
    ASTERISKD_POLL_WIFI,
    ASTERISKD_POLL_BINDER,
    ASTERISKD_POLL_SLEEP_WAKE,
    ASTERISKD_POLL_DNS,
    ASTERISKD_POLL_SOURCE_KIND_COUNT,
};

struct asteriskd_poll_source {
    int fd;
    short events;
    enum asteriskd_poll_source_kind kind;
    uint32_t slot;
    uint64_t generation;
};

struct asteriskd_poll_builder {
    struct asteriskd_poll_source sources[ASTERISKD_MAX_POLL_SOURCES];
    size_t count;
};

struct asteriskd_deadline {
    bool armed;
    int64_t monotonic_milliseconds;
};

enum asteriskd_runtime_delta_flag {
    ASTERISKD_DELTA_STOP_REQUESTED = UINT32_C(1) << 0,
    ASTERISKD_DELTA_CHILD_EXITED = UINT32_C(1) << 1,
    ASTERISKD_DELTA_NETWORK_CHANGED = UINT32_C(1) << 2,
    ASTERISKD_DELTA_RECONCILE_DUE = UINT32_C(1) << 3,
    ASTERISKD_DELTA_RULES_CHANGED = UINT32_C(1) << 4,
    ASTERISKD_DELTA_FATAL = UINT32_C(1) << 5,
    ASTERISKD_DELTA_SERVICE_PAUSE = UINT32_C(1) << 6,
    ASTERISKD_DELTA_SERVICE_RESUME = UINT32_C(1) << 7,
    ASTERISKD_DELTA_SLEEP_WAKE = UINT32_C(1) << 8,
};

struct asteriskd_runtime_delta {
    uint32_t flags;
    enum asteriskd_lifecycle_reason stop_reason;
    bool has_child_exit;
    enum asteriskd_child_role child_role;
    struct asteriskd_child_exit_status child_exit;
    bool has_rules_summary;
    uint64_t rules_generation;
    uint32_t rule_categories;
    bool has_error;
    enum asteriskd_failure_code error_code;
    enum asteriskd_component error_component;
    char error_message[256U];
};

enum asteriskd_reactor_wait_result {
    ASTERISKD_REACTOR_WAIT_ERROR = -1,
    ASTERISKD_REACTOR_WAIT_INTERRUPTED = -2,
};

struct asteriskd_runtime_reactor_backend {
    int (*monotonic_milliseconds)(void *, int64_t *);
    int (*prepare)(void *, struct asteriskd_poll_builder *, struct asteriskd_deadline *);
    int (*wait)(void *, const struct asteriskd_poll_builder *, int64_t, short *);
    int (*dispatch)(void *, const struct asteriskd_poll_source *, short,
        struct asteriskd_runtime_delta *);
    int (*expire)(void *, int64_t, struct asteriskd_runtime_delta *);
};

struct asteriskd_runtime;
typedef bool (*asteriskd_runtime_predicate)(void *);
int asteriskd_poll_builder_add(
    struct asteriskd_poll_builder *, const struct asteriskd_poll_source *);
bool asteriskd_process_poll_source_matches(
    const struct asteriskd_child_process *, const struct asteriskd_poll_source *);
void asteriskd_deadline_min(struct asteriskd_deadline *, const struct asteriskd_deadline *);
void asteriskd_runtime_delta_init(struct asteriskd_runtime_delta *);
int asteriskd_runtime_create(
    struct asteriskd_runtime **, const struct asteriskd_runtime_reactor_backend *, void *);
int asteriskd_runtime_pump_once(
    struct asteriskd_runtime *, const struct asteriskd_deadline *,
    struct asteriskd_runtime_delta *);
int asteriskd_runtime_pump_until(
    struct asteriskd_runtime *, const struct asteriskd_deadline *,
    asteriskd_runtime_predicate, void *, struct asteriskd_runtime_delta *);
int asteriskd_runtime_accept_delta(
    struct asteriskd_runtime *, const struct asteriskd_runtime_delta *);
void asteriskd_runtime_destroy(struct asteriskd_runtime *);

struct asteriskd_runtime_effect_backend {
    void *context;
    int (*save_state)(void *, const struct asteriskd_state_document *);
    int (*publish_event)(void *, enum asteriskd_control_event_type,
        const struct asteriskd_control_snapshot *, const struct asteriskd_control_error *, bool);
    int (*start_core)(void *, struct asteriskd_child_identity *);
    int (*wait_core)(void *);
    int (*ensure_platform_capability)(void *);
    int (*start_helper)(void *, struct asteriskd_child_identity *);
    int (*wait_helper)(void *);
    int (*start_matcher)(void *);
    int (*open_network)(void *);
    int (*apply_rules)(void *, bool *, uint64_t *, uint32_t *);
    int (*verify)(void *);
    int (*deep_sleep_update)(void *, struct asteriskd_deadline *);
    int (*network_immediate)(void *);
    int (*reconcile)(void *, bool *, uint64_t *, uint32_t *);
    int (*set_children_paused)(void *, bool);
    int (*quiesce_traffic)(void *);
    int (*remove_rules)(void *);
    int (*close_network)(void *);
    int (*stop_matcher)(void *);
    int (*stop_helper)(void *);
    int (*stop_core)(void *);
    int (*restore_best_effort)(void *);
};

int asteriskd_rule_batch_restore_render(
    const char *const *, const struct asteriskd_byte_buffer *, size_t,
    unsigned char **, size_t *);

enum asteriskd_runtime_effect_result {
    ASTERISKD_RUNTIME_EFFECT_READINESS_TIMEOUT = -100,
};

bool asteriskd_runtime_remove_tc_before_helper_stop(enum asteriskd_mode);
int asteriskd_runtime_supervise(
    struct asteriskd_runtime *, const struct asteriskd_config *,
    struct asteriskd_state_document *, const struct asteriskd_control_live_context *,
    const struct asteriskd_runtime_effect_backend *);
int asteriskd_runtime_start_system(
    const char *, bool *, struct asteriskd_control_result *);
int asteriskd_runtime_monitor_system(
    const char *, bool *, struct asteriskd_control_result *);
int asteriskd_runtime_boot_system(
    const char *, bool *, struct asteriskd_control_result *);

/* Runtime reactor state, owned by runtime/runtime.c. */
struct asteriskd_runtime {
    struct asteriskd_runtime_reactor_backend backend;
    void *backend_context;
    bool dispatching;
    const struct asteriskd_config *config;
    struct asteriskd_state_document *state;
    struct asteriskd_control_live_context live;
    const struct asteriskd_runtime_effect_backend *effects;
    struct asteriskd_lifecycle lifecycle;
    struct asteriskd_runtime_delta pending_delta;
    bool supervising;
    bool starting_event_published;
};

bool asteriskd_runtime_lifecycle_stop_requested(void *opaque);

#endif
