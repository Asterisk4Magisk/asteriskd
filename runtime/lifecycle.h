// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_RUNTIME_LIFECYCLE_H
#define ASTERISKD_RUNTIME_LIFECYCLE_H

#include "core/model.h"

#define ASTERISKD_LIFECYCLE_START_FAILED (-1)
#define ASTERISKD_LIFECYCLE_STOP_REQUESTED (-2)
#define ASTERISKD_LIFECYCLE_PARTIAL_FAILURE (-3)
#define ASTERISKD_LIFECYCLE_STOP_FAILED (-4)
#define ASTERISKD_LIFECYCLE_CORE_EXITED (-5)
#define ASTERISKD_LIFECYCLE_HELPER_EXITED (-6)

struct asteriskd_lifecycle_backend {
    int (*prepare)(void *);
    int (*start_core)(void *);
    int (*wait_core)(void *);
    int (*ensure_platform_capability)(void *);
    int (*start_helper)(void *);
    int (*wait_helper)(void *);
    int (*start_matcher)(void *);
    int (*open_network)(void *);
    int (*apply_rules)(void *);
    int (*verify)(void *);
    bool (*stop_requested)(void *);
    int (*set_children_paused)(void *, bool);
    int (*quiesce_traffic)(void *);
    int (*remove_rules)(void *);
    int (*close_network)(void *);
    int (*stop_matcher)(void *);
    int (*stop_helper)(void *);
    int (*stop_core)(void *);
    int (*restore_best_effort)(void *);
};

struct asteriskd_lifecycle_effect {
    bool cleanup_required;
    bool succeeded;
};

struct asteriskd_lifecycle_options {
    bool has_helper;
    bool has_matcher;
    bool requires_platform_capability;
    bool core_managed_traffic;
};

enum asteriskd_lifecycle_reason {
    ASTERISKD_LIFECYCLE_REASON_NONE,
    ASTERISKD_LIFECYCLE_REASON_CONTROL_STOP,
    ASTERISKD_LIFECYCLE_REASON_SIGTERM,
    ASTERISKD_LIFECYCLE_REASON_SIGINT,
    ASTERISKD_LIFECYCLE_REASON_START_FAILED,
    ASTERISKD_LIFECYCLE_REASON_RUNTIME_FAILED,
    ASTERISKD_LIFECYCLE_REASON_CORE_EXITED,
    ASTERISKD_LIFECYCLE_REASON_HELPER_EXITED,
};

struct asteriskd_lifecycle {
    const struct asteriskd_lifecycle_backend *backend;
    void *backend_context;
    struct asteriskd_lifecycle_effect core;
    struct asteriskd_lifecycle_effect helper;
    struct asteriskd_lifecycle_effect matcher;
    struct asteriskd_lifecycle_effect network;
    struct asteriskd_lifecycle_effect rules;
    struct asteriskd_lifecycle_options options;
    bool initialized;
    bool traffic_may_be_active;
    atomic_bool stop_was_requested;
    bool starting;
    bool stopped;
    const char *failure_stage;
    atomic_bool terminal_latch_locked;
    _Atomic(enum asteriskd_lifecycle_reason) terminal_reason;
};

int asteriskd_lifecycle_start(
    struct asteriskd_lifecycle *,
    const struct asteriskd_lifecycle_backend *,
    void *,
    const struct asteriskd_lifecycle_options *);
int asteriskd_lifecycle_stop(struct asteriskd_lifecycle *);
int asteriskd_lifecycle_pause(struct asteriskd_lifecycle *, bool stop_helper);
int asteriskd_lifecycle_resume(struct asteriskd_lifecycle *);
int asteriskd_lifecycle_request_stop(
    struct asteriskd_lifecycle *,
    enum asteriskd_lifecycle_reason);
int asteriskd_lifecycle_on_child_exit(struct asteriskd_lifecycle *, enum asteriskd_child_role);

#endif
