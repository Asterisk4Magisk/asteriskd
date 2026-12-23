// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_PROCESS_PROCESS_H
#define ASTERISKD_PROCESS_PROCESS_H

#include "core/text.h"

#define ASTERISKD_MAX_CHILD_ARGV 16U
#define ASTERISKD_MAX_PROCESS_ARGV 32U
#define ASTERISKD_MAX_CHILD_ARG 512U
#define ASTERISKD_PROCESS_MAX_ENV 256U
#define ASTERISKD_PROCESS_MAX_INHERITED_ENV 1024U
#define ASTERISKD_PROCESS_MAX_ENV_ENTRY 8192U
#define ASTERISKD_PROCESS_MAX_INHERITED_FDS 8U
#define ASTERISKD_PROCESS_TERM_GRACE_MILLIS 12000U
#define ASTERISKD_PROCESS_KILL_REAP_MILLIS 5000U
// A readiness check reads one /proc listing; a short interval keeps the
// notice delay small for children that become ready a few hundred ms in.
#define ASTERISKD_READINESS_POLL_INTERVAL_MILLIS 20U
#define ASTERISKD_ANONYMOUS_CREATE_CLOEXEC UINT32_C(0x1)
#define ASTERISKD_ANONYMOUS_CREATE_ALLOW_SEALING UINT32_C(0x2)
#define ASTERISKD_ANONYMOUS_SEAL_WRITE UINT32_C(0x1)
#define ASTERISKD_ANONYMOUS_SEAL_GROW UINT32_C(0x2)
#define ASTERISKD_ANONYMOUS_SEAL_SHRINK UINT32_C(0x4)
#define ASTERISKD_ANONYMOUS_SEAL_SEAL UINT32_C(0x8)
#define ASTERISKD_ANONYMOUS_REQUIRED_SEALS (ASTERISKD_ANONYMOUS_SEAL_WRITE | \
    ASTERISKD_ANONYMOUS_SEAL_GROW | ASTERISKD_ANONYMOUS_SEAL_SHRINK | \
    ASTERISKD_ANONYMOUS_SEAL_SEAL)

enum asteriskd_process_output_mode {
    ASTERISKD_PROCESS_OUTPUT_CAPTURE,
    ASTERISKD_PROCESS_OUTPUT_APPEND_CORE_LOG,
    ASTERISKD_PROCESS_OUTPUT_DISCARD,
    ASTERISKD_PROCESS_OUTPUT_COUNT,
};

struct asteriskd_process_spec {
    char executable_path[ASTERISKD_MAX_PATH];
    char working_directory[ASTERISKD_MAX_PATH];
    char output_path[ASTERISKD_MAX_PATH];
    uint32_t uid;
    uint32_t gid;
    char argv[ASTERISKD_MAX_PROCESS_ARGV][ASTERISKD_MAX_CHILD_ARG];
    size_t argc;
    char **environment;
    size_t environment_count;
    int inherited_fds[ASTERISKD_PROCESS_MAX_INHERITED_FDS];
    int inherited_fd_targets[ASTERISKD_PROCESS_MAX_INHERITED_FDS];
    size_t inherited_fd_count;
    enum asteriskd_process_output_mode output_mode;
    bool prepare_access_log;
    bool unlimited_locked_memory;
    bool freeze_on_pause;
};

struct asteriskd_helper_documents {
    struct asteriskd_anonymous_document config;
    bool has_direct_cidrs;
    struct asteriskd_anonymous_document direct_ipv4;
    struct asteriskd_anonymous_document direct_ipv6;
};

struct asteriskd_matcher_documents {
    struct asteriskd_anonymous_document policy;
    bool has_direct_cidrs;
    struct asteriskd_anonymous_document direct_ipv4;
    struct asteriskd_anonymous_document direct_ipv6;
};

struct asteriskd_anonymous_file {
    int fd;
    bool owned;
    size_t length;
};

struct asteriskd_anonymous_file_backend {
    void *context;
    int (*create)(void *, const char *, uint32_t, int *);
    ptrdiff_t (*write)(void *, int, const void *, size_t);
    int (*rewind)(void *, int);
    int (*add_seals)(void *, int, uint32_t);
    int (*get_seals)(void *, int, uint32_t *);
    int (*close)(void *, int);
};

struct asteriskd_helper_launch {
    struct asteriskd_process_spec process;
    struct asteriskd_anonymous_file config_file;
    bool has_direct_cidrs;
    struct asteriskd_anonymous_file direct_ipv4_file;
    struct asteriskd_anonymous_file direct_ipv6_file;
};

struct asteriskd_matcher_launch {
    struct asteriskd_process_spec process;
    struct asteriskd_anonymous_file policy_file;
    bool has_direct_cidrs;
    struct asteriskd_anonymous_file direct_ipv4_file;
    struct asteriskd_anonymous_file direct_ipv6_file;
};

int asteriskd_core_process_spec(
    const struct asteriskd_config *, const char *const *,
    struct asteriskd_process_spec *, char *, size_t);
void asteriskd_process_spec_destroy(struct asteriskd_process_spec *);
/* Shared adapter helpers; callers still own the enclosing process spec. */
int asteriskd_process_environment_rebuild(
    const char *const *, struct asteriskd_process_spec *);
int asteriskd_process_environment_add(
    struct asteriskd_process_spec *, const char *, const char *);
int asteriskd_process_argument_add(
    struct asteriskd_process_spec *, const char *);
/* Maps an owned descriptor to a fixed child descriptor number; both must be unique. */
int asteriskd_process_inherit_fd(struct asteriskd_process_spec *, int source, int target);
int asteriskd_log_sibling_path(const char *, const char *, char *, size_t);
int asteriskd_anonymous_file_create(
    const struct asteriskd_anonymous_file_backend *, const char *,
    const struct asteriskd_anonymous_document *, struct asteriskd_anonymous_file *,
    char *, size_t);
int asteriskd_anonymous_file_close(
    const struct asteriskd_anonymous_file_backend *, struct asteriskd_anonymous_file *);
const struct asteriskd_anonymous_file_backend *asteriskd_system_anonymous_file_backend(void);
int asteriskd_helper_launch_prepare(
    const struct asteriskd_config *, const char *const *,
    const struct asteriskd_anonymous_file_backend *,
    struct asteriskd_helper_launch *, char *, size_t);
int asteriskd_helper_launch_destroy(
    const struct asteriskd_anonymous_file_backend *, struct asteriskd_helper_launch *);
int asteriskd_matcher_launch_prepare(
    const struct asteriskd_config *, const char *const *,
    const struct asteriskd_anonymous_file_backend *,
    struct asteriskd_matcher_launch *, char *, size_t);
int asteriskd_matcher_launch_destroy(
    const struct asteriskd_anonymous_file_backend *, struct asteriskd_matcher_launch *);

struct asteriskd_child_setup_backend {
    void *context;
    int (*restore_signals)(void *);
    int (*create_session)(void *);
    int (*set_nofile_limit)(void *, uint64_t);
    int (*set_memlock_unlimited)(void *);
    int (*clear_supplementary_groups)(void *);
    int (*set_gid)(void *, uint32_t);
    int (*set_uid)(void *, uint32_t);
    int (*set_parent_death_signal)(void *, int);
    int (*get_parent_pid)(void *, int *);
    int (*prepare_descriptors)(void *, const struct asteriskd_process_spec *);
    int (*exec_process)(void *, const struct asteriskd_process_spec *);
};

struct asteriskd_child_identity {
    enum asteriskd_child_role role;
    enum asteriskd_child_type type;
    int pid;
    int process_group_id;
    uint64_t start_time_ticks;
    uint64_t exe_device;
    uint64_t exe_inode;
    char argv[ASTERISKD_MAX_PROCESS_ARGV][ASTERISKD_MAX_CHILD_ARG];
    size_t argc;
};

struct asteriskd_process_identity_backend {
    void *context;
    int (*read_stat)(void *, int, char *, size_t, size_t *);
    int (*read_exe_identity)(void *, int, uint64_t *, uint64_t *);
    int (*read_cmdline)(void *, int, unsigned char *, size_t, size_t *);
};

int asteriskd_process_identity_read(
    const struct asteriskd_process_identity_backend *, int,
    enum asteriskd_child_role, enum asteriskd_child_type,
    const struct asteriskd_process_spec *, struct asteriskd_child_identity *,
    char *, size_t);
const struct asteriskd_process_identity_backend *asteriskd_system_process_identity_backend(void);

enum asteriskd_readiness_result {
    ASTERISKD_READINESS_PENDING = 0,
    ASTERISKD_READINESS_READY = 1,
    ASTERISKD_READINESS_TIMEOUT = -1,
    ASTERISKD_READINESS_CONFLICT = -2,
    ASTERISKD_READINESS_CHILD_LOST = -3,
    ASTERISKD_READINESS_STOP_REQUESTED = -4,
    ASTERISKD_READINESS_IO = -5,
};

enum asteriskd_readiness_kind {
    ASTERISKD_READINESS_PORT,
    ASTERISKD_READINESS_INTERFACE,
};

struct asteriskd_readiness_target {
    enum asteriskd_readiness_kind kind;
    union {
        uint16_t port;
        const char *interface_name;
    };
};

struct asteriskd_readiness_tracker {
    enum asteriskd_child_role role;
    struct asteriskd_readiness_target target;
    uint64_t deadline_milliseconds;
    bool initialized;
};

struct asteriskd_readiness_backend {
    void *context;
    int (*child_alive)(void *, const struct asteriskd_child_identity *, bool *);
    int (*listener_ready)(void *, int, uint16_t, bool *);
    int (*interface_exists)(void *, const char *, bool *);
};

int asteriskd_readiness_preflight(
    const struct asteriskd_config *, enum asteriskd_child_role,
    const struct asteriskd_readiness_backend *);
int asteriskd_readiness_init(
    const struct asteriskd_config *, enum asteriskd_child_role, uint64_t,
    const struct asteriskd_readiness_backend *, struct asteriskd_readiness_tracker *);
int asteriskd_readiness_poll(
    const struct asteriskd_readiness_tracker *,
    const struct asteriskd_child_identity *, const struct asteriskd_readiness_backend *,
    uint64_t, bool);
int asteriskd_readiness_target_describe(
    const struct asteriskd_readiness_target *, char *, size_t);

struct asteriskd_child_exit_status {
    bool has_exit_code;
    int exit_code;
    bool has_signal;
    int signal_number;
};

struct asteriskd_child_process {
    int pid;
    int process_group_id;
    int pidfd;
    int stdout_fd;
    int stderr_fd;
    int setup_status_fd;
    bool owns_pidfd;
    bool owns_stdout_fd;
    bool owns_stderr_fd;
    bool owns_setup_status_fd;
    bool resume_before_stop;
    char access_log_error[128U];
};

enum asteriskd_child_setup_message_kind {
    ASTERISKD_CHILD_SETUP_WARNING_NOFILE = 1,
    ASTERISKD_CHILD_SETUP_FATAL = 2,
};

struct asteriskd_child_setup_message {
    uint32_t magic;
    uint32_t kind;
    int32_t error_number;
};
#define ASTERISKD_CHILD_SETUP_MESSAGE_MAGIC UINT32_C(0x41535432)

struct asteriskd_child_setup_stream {
    unsigned char partial[sizeof(struct asteriskd_child_setup_message)];
    size_t partial_length;
    bool nofile_warning;
    bool fatal;
    int fatal_error_number;
    bool complete;
};

enum asteriskd_child_setup_stream_result {
    ASTERISKD_CHILD_SETUP_PENDING = 0,
    ASTERISKD_CHILD_SETUP_EXECUTED = 1,
    ASTERISKD_CHILD_SETUP_FAILED = -1,
    ASTERISKD_CHILD_SETUP_INVALID = -2,
};

int asteriskd_process_spawn_system(
    const struct asteriskd_process_spec *, struct asteriskd_child_process *, char *, size_t);
void asteriskd_child_process_close(struct asteriskd_child_process *);
int asteriskd_child_exit_status_from_wait(int, struct asteriskd_child_exit_status *);
void asteriskd_child_setup_stream_init(struct asteriskd_child_setup_stream *);
int asteriskd_child_setup_stream_feed(
    struct asteriskd_child_setup_stream *, const void *, size_t, bool);

struct asteriskd_stop_role_state {
    bool present;
    bool cleanup_required;
    bool term_sent;
    bool kill_sent;
    bool signal_failed;
    bool reaped;
    struct asteriskd_child_identity identity;
    struct asteriskd_child_exit_status exit_status;
};

struct asteriskd_stop_coordinator {
    struct asteriskd_stop_role_state core;
    struct asteriskd_stop_role_state helper;
    uint64_t term_deadline_milliseconds;
    uint64_t kill_deadline_milliseconds;
    bool active;
    bool initialized;
};

struct asteriskd_stop_backend {
    void *context;
    int (*identity_valid)(void *, const struct asteriskd_child_identity *, bool *);
    int (*signal_group)(void *, const struct asteriskd_child_identity *, int);
    int (*reap)(void *, const struct asteriskd_child_identity *, bool *,
        struct asteriskd_child_exit_status *);
};

struct asteriskd_system_process_context {
    const struct asteriskd_process_identity_backend *identity_backend;
    const struct asteriskd_process_spec *core_spec;
    const struct asteriskd_process_spec *helper_spec;
};

enum asteriskd_stop_result {
    ASTERISKD_STOP_PENDING = 0,
    ASTERISKD_STOP_COMPLETE = 1,
    ASTERISKD_STOP_FAILED = -1,
};

void asteriskd_stop_coordinator_init(struct asteriskd_stop_coordinator *);
int asteriskd_stop_coordinator_begin(
    struct asteriskd_stop_coordinator *, const struct asteriskd_child_identity *,
    const struct asteriskd_child_identity *, const struct asteriskd_stop_backend *, uint64_t);
int asteriskd_stop_coordinator_poll(
    struct asteriskd_stop_coordinator *, const struct asteriskd_stop_backend *, uint64_t);
int asteriskd_system_process_backends_init(
    struct asteriskd_system_process_context *, const struct asteriskd_process_spec *,
    const struct asteriskd_process_spec *, struct asteriskd_readiness_backend *,
    struct asteriskd_stop_backend *);
int asteriskd_process_wait_state_describe(int pid, char *out, size_t size);

#endif
