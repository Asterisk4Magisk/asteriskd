// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_CORE_LOG_H
#define ASTERISKD_CORE_LOG_H

#include "core/model.h"

#define ASTERISKD_LOG_REDACTION "[REDACTED]"
#define ASTERISKD_LOG_OK 0
#define ASTERISKD_LOG_INVALID (-30)
#define ASTERISKD_LOG_IO (-31)
#define ASTERISKD_LOG_NO_MEMORY (-32)

enum asteriskd_log_level {
    ASTERISKD_LOG_LEVEL_DEBUG,
    ASTERISKD_LOG_LEVEL_INFO,
    ASTERISKD_LOG_LEVEL_WARNING,
    ASTERISKD_LOG_LEVEL_ERROR,
    ASTERISKD_LOG_LEVEL_COUNT,
};

enum asteriskd_log_event {
    ASTERISKD_LOG_EVENT_STARTING,
    ASTERISKD_LOG_EVENT_RUNNING,
    ASTERISKD_LOG_EVENT_STOPPING,
    ASTERISKD_LOG_EVENT_STOPPED,
    ASTERISKD_LOG_EVENT_CHILD_OUTPUT,
    ASTERISKD_LOG_EVENT_STATE_LOADED,
    ASTERISKD_LOG_EVENT_STATE_SAVED,
    ASTERISKD_LOG_EVENT_STATE_INVALID,
    ASTERISKD_LOG_EVENT_NETWORK_CHANGED,
    ASTERISKD_LOG_EVENT_CAPABILITY_ADJUSTED,
    ASTERISKD_LOG_EVENT_IO_ERROR,
    ASTERISKD_LOG_EVENT_DIAGNOSTIC,
    ASTERISKD_LOG_EVENT_COUNT,
};

enum asteriskd_log_stream {
    ASTERISKD_LOG_STREAM_STDOUT,
    ASTERISKD_LOG_STREAM_STDERR,
    ASTERISKD_LOG_STREAM_COUNT,
};

enum asteriskd_core_start_failure_stage {
    ASTERISKD_CORE_START_FAILURE_PROCESS_SPEC = 0,
    ASTERISKD_CORE_START_FAILURE_BACKEND_INIT = 1,
    ASTERISKD_CORE_START_FAILURE_READINESS_PREFLIGHT = 2,
    ASTERISKD_CORE_START_FAILURE_SPAWN = 3,
    ASTERISKD_CORE_START_FAILURE_CLOCK = 4,
    ASTERISKD_CORE_START_FAILURE_SETUP_WAIT = 5,
    ASTERISKD_CORE_START_FAILURE_SETUP_RESULT = 6,
    ASTERISKD_CORE_START_FAILURE_IDENTITY = 7,
};

struct asteriskd_core_start_diagnostic {
    enum asteriskd_core_start_failure_stage stage;
    bool setup_complete;
    bool setup_fatal;
    int setup_error_number;
    bool reaped;
    const char *detail;
};

int asteriskd_core_start_diagnostic_format(
    const struct asteriskd_core_start_diagnostic *, char *, size_t);

struct asteriskd_local_time {
    int year;
    int month;
    int day;
    int hour;
    int minute;
    int second;
    int millisecond;
    int utc_offset_minutes;
};

enum asteriskd_log_open_flags {
    ASTERISKD_LOG_OPEN_APPEND = 1U << 0,
    ASTERISKD_LOG_OPEN_CREATE = 1U << 1,
    ASTERISKD_LOG_OPEN_NOFOLLOW = 1U << 2,
    ASTERISKD_LOG_OPEN_CLOEXEC = 1U << 3,
    ASTERISKD_LOG_OPEN_DIRECTORY = 1U << 4,
    ASTERISKD_LOG_OPEN_NONBLOCK = 1U << 5,
};

struct asteriskd_log_file_metadata {
    enum asteriskd_file_kind kind;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
};

struct asteriskd_log_file_backend {
    int (*open_root)(void *, uint32_t, int *);
    int (*openat_fd)(void *, int, const char *, uint32_t, uint32_t, int *);
    int (*fstat_fd)(void *, int, struct asteriskd_log_file_metadata *);
    int (*fchown_fd)(void *, int, uint32_t, uint32_t);
    int (*fchmod_fd)(void *, int, uint32_t);
    ptrdiff_t (*write_fd)(void *, int, const void *, size_t);
    int (*close_fd)(void *, int);
};

int asteriskd_log_open_append_fd(
    const char *, int *, char *, size_t);
int asteriskd_log_prepare_file(const char *, char *, size_t);

struct asteriskd_logger {
    int fd;
    bool fd_owned;
    int parent_fd;
    bool parent_fd_owned;
    bool opened;
    bool failed;
    unsigned char age_secret[ASTERISKD_MAX_SECRET_KEY];
    size_t age_secret_length;
    const struct asteriskd_log_file_backend *file_backend;
    void *file_context;
};

int asteriskd_log_open(
    struct asteriskd_logger *, const char *, const unsigned char *, size_t,
    char *, size_t);
int asteriskd_log_line(
    struct asteriskd_logger *, enum asteriskd_log_level, enum asteriskd_component,
    enum asteriskd_log_event, const char *);
void asteriskd_log_diagnostic(
    enum asteriskd_log_level, enum asteriskd_component, const char *,
    int (*)(void *, const char *, size_t), void *);
void asteriskd_log_stderr(
    enum asteriskd_log_level, enum asteriskd_component, const char *);
int asteriskd_log_close(struct asteriskd_logger *);

#endif
