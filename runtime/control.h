// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_RUNTIME_CONTROL_H
#define ASTERISKD_RUNTIME_CONTROL_H

#include "core/state.h"
#include "network/dns.h"

#define ASTERISKD_CONTROL_PROTOCOL_VERSION 2U
#define ASTERISKD_CONTROL_MAX_PAYLOAD 65536U
#define ASTERISKD_CONTROL_REQUEST_TIMEOUT_MILLIS 2000U
#define ASTERISKD_CONTROL_MAX_REQUEST_ID 64U
#define ASTERISKD_CONTROL_MAX_CLIENTS 16U
#define ASTERISKD_CONTROL_WATCH_QUEUE_CAPACITY 262144U
#define ASTERISKD_CONTROL_WATCH_STALL_MILLIS 5000U

enum asteriskd_control_method {
    ASTERISKD_CONTROL_METHOD_STATUS,
    ASTERISKD_CONTROL_METHOD_STOP,
    ASTERISKD_CONTROL_METHOD_SHUTDOWN,
    ASTERISKD_CONTROL_METHOD_WATCH,
    ASTERISKD_CONTROL_METHOD_DNS_SUSPEND,
    ASTERISKD_CONTROL_METHOD_DNS_RESUME,
    ASTERISKD_CONTROL_METHOD_DNS_ABORT,
    ASTERISKD_CONTROL_METHOD_COUNT,
};

enum asteriskd_control_result_code {
    ASTERISKD_CONTROL_RESULT_OK,
    ASTERISKD_CONTROL_RESULT_ALREADY_RUNNING,
    ASTERISKD_CONTROL_RESULT_NOT_RUNNING,
    ASTERISKD_CONTROL_RESULT_PERMISSION_DENIED,
    ASTERISKD_CONTROL_RESULT_INVALID_REQUEST,
    ASTERISKD_CONTROL_RESULT_CONFIG_INVALID,
    ASTERISKD_CONTROL_RESULT_UNSUPPORTED_COMBINATION,
    ASTERISKD_CONTROL_RESULT_START_FAILED,
    ASTERISKD_CONTROL_RESULT_STOP_FAILED,
    ASTERISKD_CONTROL_RESULT_INTERNAL_ERROR,
    ASTERISKD_CONTROL_RESULT_CODE_COUNT,
};

enum asteriskd_control_event_type {
    ASTERISKD_CONTROL_EVENT_STARTING,
    ASTERISKD_CONTROL_EVENT_RUNNING,
    ASTERISKD_CONTROL_EVENT_RULES_CHANGED,
    ASTERISKD_CONTROL_EVENT_STOPPING,
    ASTERISKD_CONTROL_EVENT_STOPPED,
    ASTERISKD_CONTROL_EVENT_CORE_EXITED,
    ASTERISKD_CONTROL_EVENT_HELPER_FAILED,
    ASTERISKD_CONTROL_EVENT_FAILED,
    ASTERISKD_CONTROL_EVENT_PAUSED,
    ASTERISKD_CONTROL_EVENT_TYPE_COUNT,
};

enum asteriskd_control_decode_outcome {
    ASTERISKD_CONTROL_DECODE_VALID,
    ASTERISKD_CONTROL_DECODE_INVALID_REQUEST,
    ASTERISKD_CONTROL_DECODE_SILENT_REJECT,
};

struct asteriskd_control_request {
    char request_id[ASTERISKD_CONTROL_MAX_REQUEST_ID + 1U];
    enum asteriskd_control_method method;
    uint64_t instance_id, cycle_id, generation;
};

struct asteriskd_control_error {
    enum asteriskd_failure_code code;
    enum asteriskd_component component;
    char *message;
    size_t message_length;
    bool has_exit_code;
    int exit_code;
    bool has_signal;
    int signal;
};

struct asteriskd_control_rules {
    bool active;
    uint64_t generation;
    uint32_t categories;
};

struct asteriskd_control_network {
    bool ipv4_ready;
    bool ipv6_enabled;
    bool ipv6_ready;
};

struct asteriskd_control_snapshot {
    struct asteriskd_dns_snapshot dns_enhancement;
    enum asteriskd_phase phase;
    enum asteriskd_owner owner;
    enum asteriskd_core_type core_type;
    enum asteriskd_mode mode;
    int supervisor_pid;
    bool has_core_pid;
    int core_pid;
    enum asteriskd_helper_type helper_type;
    bool has_helper_pid;
    int helper_pid;
    bool matcher_configured;
    bool matcher_active;
    struct asteriskd_control_rules rules;
    struct asteriskd_control_network network;
    bool has_error;
    struct asteriskd_control_error error;
};

struct asteriskd_control_live_context {
    const struct asteriskd_dns_snapshot *dns_enhancement;
    int supervisor_pid;
    bool ipv6_enabled;
};

struct asteriskd_control_result {
    enum asteriskd_control_result_code code;
    bool has_snapshot;
    struct asteriskd_control_snapshot snapshot;
    bool has_message;
    char *message;
    size_t message_length;
};

struct asteriskd_control_response {
    char request_id[ASTERISKD_CONTROL_MAX_REQUEST_ID + 1U];
    struct asteriskd_control_result result;
};

struct asteriskd_control_event {
    uint64_t sequence;
    enum asteriskd_control_event_type type;
    struct asteriskd_control_snapshot snapshot;
    bool has_details;
    struct asteriskd_control_error details;
};
int asteriskd_control_snapshot_from_state(
    const struct asteriskd_state_document *, const struct asteriskd_control_live_context *,
    struct asteriskd_control_snapshot *);
int asteriskd_control_result_exit_code(enum asteriskd_control_result_code);
int asteriskd_control_result_set_message(
    struct asteriskd_control_result *, const char *, size_t);
int asteriskd_control_snapshot_copy(
    struct asteriskd_control_snapshot *, const struct asteriskd_control_snapshot *);
void asteriskd_control_snapshot_destroy(struct asteriskd_control_snapshot *);
void asteriskd_control_result_destroy(struct asteriskd_control_result *);
void asteriskd_control_response_destroy(struct asteriskd_control_response *);

enum asteriskd_control_backend_result {
    ASTERISKD_CONTROL_BACKEND_OK = 0,
    ASTERISKD_CONTROL_BACKEND_ERROR = -1,
    ASTERISKD_CONTROL_BACKEND_AGAIN = -2,
    ASTERISKD_CONTROL_BACKEND_INTERRUPTED = -3,
};

enum asteriskd_control_listener_result {
    ASTERISKD_CONTROL_LISTENER_ERROR = -1,
    ASTERISKD_CONTROL_LISTENER_OK = 0,
    ASTERISKD_CONTROL_LISTENER_IN_USE = 1,
};

enum asteriskd_control_listener_result asteriskd_control_listener_open(int *);

enum asteriskd_cli_command {
    ASTERISKD_CLI_START,
    ASTERISKD_CLI_MONITOR,
    ASTERISKD_CLI_BOOT,
    ASTERISKD_CLI_STATUS,
    ASTERISKD_CLI_STOP,
    ASTERISKD_CLI_SHUTDOWN,
    ASTERISKD_CLI_WATCH,
    ASTERISKD_CLI_DNS_SUSPEND,
    ASTERISKD_CLI_DNS_RESUME,
    ASTERISKD_CLI_DNS_ABORT,
};

struct asteriskd_cli_invocation {
    enum asteriskd_cli_command command;
    bool watch_until_running;
    uint64_t instance_id, cycle_id, generation;
    char path[ASTERISKD_MAX_PATH];
};

enum asteriskd_control_connect_result {
    ASTERISKD_CONTROL_CONNECT_ERROR = -1,
    ASTERISKD_CONTROL_CONNECT_OK = 0,
    ASTERISKD_CONTROL_CONNECT_IN_PROGRESS = 1,
    ASTERISKD_CONTROL_CONNECT_ABSENT = 2,
};

enum asteriskd_control_wait_result {
    ASTERISKD_CONTROL_WAIT_ERROR = -1,
    ASTERISKD_CONTROL_WAIT_READY = 0,
    ASTERISKD_CONTROL_WAIT_TIMEOUT = 1,
    ASTERISKD_CONTROL_WAIT_INTERRUPTED = 2,
};

enum asteriskd_control_client_result {
    ASTERISKD_CONTROL_CLIENT_OK = 0,
    ASTERISKD_CONTROL_CLIENT_ABSENT = 1,
    ASTERISKD_CONTROL_CLIENT_TIMEOUT = 2,
    ASTERISKD_CONTROL_CLIENT_PROTOCOL_ERROR = 3,
    ASTERISKD_CONTROL_CLIENT_IO_ERROR = 4,
};

struct asteriskd_control_client_backend {
    int (*monotonic_milliseconds)(void *, uint64_t *);
    enum asteriskd_control_connect_result (*connect_abstract)(
        void *, const unsigned char *, size_t, int *);
    enum asteriskd_control_connect_result (*finish_connect)(void *, int);
    enum asteriskd_control_wait_result (*wait_ready)(
        void *, int, bool, bool, uint64_t, bool *, bool *);
    ptrdiff_t (*read_fd)(void *, int, void *, size_t);
    ptrdiff_t (*write_fd)(void *, int, const void *, size_t);
    int (*close_fd)(void *, int);
};

enum asteriskd_control_sink_result {
    ASTERISKD_CONTROL_SINK_ERROR = -1,
    ASTERISKD_CONTROL_SINK_CONTINUE = 0,
    ASTERISKD_CONTROL_SINK_STOP = 1,
};

typedef int (*asteriskd_control_line_sink)(void *, const char *, size_t);
enum asteriskd_control_client_result asteriskd_control_client_run(
    enum asteriskd_control_method, const char *,
    asteriskd_control_line_sink, void *, struct asteriskd_control_response *);

enum asteriskd_control_client_result asteriskd_control_request_run(
    const struct asteriskd_control_request *, asteriskd_control_line_sink, void *, struct asteriskd_control_response *);

struct asteriskd_cli_backend {
    enum asteriskd_control_client_result (*control_request)(void *,
        const struct asteriskd_control_request *, asteriskd_control_line_sink, void *, struct asteriskd_control_response *);
    uint32_t (*effective_uid)(void *);
    enum asteriskd_control_client_result (*control_client)(
        void *, enum asteriskd_control_method, const char *,
        asteriskd_control_line_sink, void *, struct asteriskd_control_response *);
    int (*run_start)(
        void *, const char *, bool *, struct asteriskd_control_result *);
    int (*run_monitor)(
        void *, const char *, bool *, struct asteriskd_control_result *);
    int (*run_boot)(
        void *, const char *, bool *, struct asteriskd_control_result *);
    int (*write_stdout)(void *, const char *, size_t);
    int (*write_stderr)(void *, const char *, size_t);
};

int asteriskd_cli_main_with_backend(
    int, const char *const *, const struct asteriskd_cli_backend *, void *);

struct asteriskd_control_transport_backend {
    int (*accept_client)(void *, int, int *, uint32_t *);
    ptrdiff_t (*read_client)(void *, int, void *, size_t);
    ptrdiff_t (*write_client)(void *, int, const void *, size_t);
    int (*close_fd)(void *, int);
};

struct asteriskd_control_callbacks {
    int (*snapshot)(void *, struct asteriskd_control_snapshot *);
    int (*request_stop)(void *);
    int (*request_shutdown)(void *);
    int (*request_dns)(void *, const struct asteriskd_control_request *, bool);
    void *context;
};

struct asteriskd_control_interest {
    int fd;
    bool readable;
    bool writable;
};

struct asteriskd_control_server;
int asteriskd_control_server_create(
    struct asteriskd_control_server **, int,
    const struct asteriskd_control_callbacks *);
void asteriskd_control_server_enable_accepting(
    struct asteriskd_control_server *, bool);
void asteriskd_control_server_close_listener(
    struct asteriskd_control_server *);
int asteriskd_control_server_listener_fd(
    const struct asteriskd_control_server *);
size_t asteriskd_control_server_interests(
    const struct asteriskd_control_server *,
    struct asteriskd_control_interest *, size_t);
bool asteriskd_control_server_next_deadline(
    const struct asteriskd_control_server *, uint64_t *);
int asteriskd_control_server_dispatch(
    struct asteriskd_control_server *, int, bool, bool, bool, uint64_t);
int asteriskd_control_server_tick(
    struct asteriskd_control_server *, uint64_t);
int asteriskd_control_server_publish_event(
    struct asteriskd_control_server *, enum asteriskd_control_event_type,
    const struct asteriskd_control_snapshot *,
    const struct asteriskd_control_error *, bool, uint64_t);
int asteriskd_control_server_finish_stop(
    struct asteriskd_control_server *,
    const struct asteriskd_control_result *, uint64_t);
bool asteriskd_control_server_drained(
    const struct asteriskd_control_server *);
void asteriskd_control_server_destroy(
    struct asteriskd_control_server *);

#endif
