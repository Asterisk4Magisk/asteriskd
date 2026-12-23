// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_CORE_CONFIG_H
#define ASTERISKD_CORE_CONFIG_H

#include "core/model.h"
#include "service/service.h"

#define ASTERISKD_CONFIG_VERSION 8U
#define ASTERISKD_MAX_JSON_SIZE (8U * 1024U * 1024U)
#define ASTERISKD_JSON_MAX_TOKENS 262144U
#define ASTERISKD_JSON_MAX_DEPTH 64U
#define ASTERISKD_MAX_COMPONENT_NAME 256U
#define ASTERISKD_MAX_CIDRS 512U
#define ASTERISKD_MAX_DIRECT_CIDRS 32768U
#define ASTERISKD_MAX_UIDS 8192U
#define ASTERISKD_MAX_HOST 256U
#define ASTERISKD_MAX_TUNNEL_NAME 64U

enum asteriskd_json_type {
    ASTERISKD_JSON_OBJECT,
    ASTERISKD_JSON_ARRAY,
    ASTERISKD_JSON_STRING,
    ASTERISKD_JSON_NUMBER,
    ASTERISKD_JSON_TRUE,
    ASTERISKD_JSON_FALSE,
    ASTERISKD_JSON_NULL,
};

struct asteriskd_json_token {
    enum asteriskd_json_type type;
    size_t start;
    size_t end;
    size_t parent;
    size_t child_count;
};

struct asteriskd_json_document {
    const char *source;
    struct asteriskd_json_token *tokens;
    size_t token_count;
    size_t token_capacity;
};

enum asteriskd_app_policy_mode {
    ASTERISKD_APP_POLICY_GLOBAL,
    ASTERISKD_APP_POLICY_BLACKLIST,
    ASTERISKD_APP_POLICY_WHITELIST,
};

enum asteriskd_helper_type {
    ASTERISKD_HELPER_NONE,
    ASTERISKD_HELPER_HEV_SOCKS5_TUNNEL,
    ASTERISKD_HELPER_BPF2SOCKS,
};

struct asteriskd_matcher_config {
    bool enabled;
    char executable_path[ASTERISKD_MAX_PATH];
};

struct asteriskd_hev_helper_config {
    char executable_path[ASTERISKD_MAX_PATH];
    char socks_host[ASTERISKD_MAX_HOST];
    uint16_t socks_port;
    char flow_metadata_token[33];
    char tunnel_name[ASTERISKD_MAX_TUNNEL_NAME];
    uint32_t mtu;
    char ipv4_address[ASTERISKD_MAX_CIDR];
    bool has_ipv6_address;
    char ipv6_address[ASTERISKD_MAX_CIDR];
    bool multi_queue;
    bool tcp_fast_open;
    uint32_t tcp_read_write_timeout_milliseconds;
    uint32_t udp_read_write_timeout_milliseconds;
};

struct asteriskd_bpf_helper_config {
    char executable_path[ASTERISKD_MAX_PATH];
    char bridge_listen_address[ASTERISKD_MAX_HOST];
    uint16_t bridge_port;
    char socks_host[ASTERISKD_MAX_HOST];
    uint16_t socks_port;
    char flow_metadata_token[33];
    uint32_t worker_count;
    uint32_t tcp_buffer_size;
    uint32_t max_tcp_sessions;
    uint32_t connect_timeout_milliseconds;
    uint32_t tcp_idle_timeout_milliseconds;
    uint32_t udp_socket_buffer_size;
    uint32_t udp_batch_size;
    uint32_t max_udp_sessions;
    uint32_t max_udp_bindings;
    uint32_t udp_idle_timeout_milliseconds;
    uint32_t max_udp_pending_bytes;
    uint32_t dns_transaction_timeout_milliseconds;
};

struct asteriskd_helper_config {
    enum asteriskd_helper_type type;
    union {
        struct asteriskd_hev_helper_config hev;
        struct asteriskd_bpf_helper_config bpf;
    } value;
};

struct asteriskd_direct_cidrs {
    char (*ipv4)[ASTERISKD_MAX_CIDR];
    size_t ipv4_count;
    char (*ipv6)[ASTERISKD_MAX_CIDR];
    size_t ipv6_count;
};

struct asteriskd_config {
    enum asteriskd_owner owner;
    enum asteriskd_core_type core_type;
    enum asteriskd_mode mode;
    char core_executable_path[ASTERISKD_MAX_PATH];
    char core_config_path[ASTERISKD_MAX_PATH];
    char state_path[ASTERISKD_MAX_PATH];
    char log_path[ASTERISKD_MAX_PATH];
    char working_directory[ASTERISKD_MAX_PATH];
    uint32_t readiness_timeout_milliseconds;
    bool has_age_secret_key;
    char age_secret_key[ASTERISKD_MAX_SECRET_KEY];
    bool has_runtime_event_receiver;
    char runtime_event_receiver[ASTERISKD_MAX_COMPONENT_NAME];

    bool enable_ipv6;
    bool disable_system_ipv6;
    bool enable_local_dns;
    bool dns_enhancement;
    uint64_t core_dns_generation;
    bool enable_fake_dns;
    bool enable_fake_icmp;
    bool has_fake_dns_ipv4_pool;
    char fake_dns_ipv4_pool[ASTERISKD_MAX_CIDR];
    char ignored_interfaces[ASTERISKD_MAX_INTERFACES][ASTERISKD_MAX_INTERFACE_NAME];
    size_t ignored_interface_count;
    char virtual_interfaces[ASTERISKD_MAX_INTERFACES][ASTERISKD_MAX_INTERFACE_NAME];
    size_t virtual_interface_count;
    char hotspot_interfaces[ASTERISKD_MAX_INTERFACES][ASTERISKD_MAX_INTERFACE_NAME];
    size_t hotspot_interface_count;
    char proxy_private_cidrs[ASTERISKD_MAX_CIDRS][ASTERISKD_MAX_CIDR];
    size_t proxy_private_cidr_count;
    char bypass_private_cidrs[ASTERISKD_MAX_CIDRS][ASTERISKD_MAX_CIDR];
    size_t bypass_private_cidr_count;
    enum asteriskd_app_policy_mode app_policy_mode;
    uint32_t *uids;
    size_t uid_count;
    uint32_t *bypass_uids;
    size_t bypass_uid_count;
    bool has_direct_cidr_paths;
    char direct_cidr_path_v4[ASTERISKD_MAX_PATH];
    char direct_cidr_path_v6[ASTERISKD_MAX_PATH];
    struct asteriskd_direct_cidrs *direct_cidrs;

    uint16_t transparent_port;
    uint16_t command_api_port;
    char tunnel_name[ASTERISKD_MAX_TUNNEL_NAME];
    bool has_stats_api;
    uint16_t stats_api_port;
    uint32_t stats_api_uid;
    struct asteriskd_matcher_config matcher;
    struct asteriskd_helper_config helper;
    struct asteriskd_service_control_config service_control;
    bool deep_sleep;

};

size_t asteriskd_json_next_direct(const struct asteriskd_json_document *, size_t, size_t);
int asteriskd_json_parse(const char *, size_t, struct asteriskd_json_document *, char *, size_t);
void asteriskd_json_document_destroy(struct asteriskd_json_document *);
bool asteriskd_interface_selector_valid(const char *);
bool asteriskd_interface_tracked(const struct asteriskd_config *, const char *);
bool asteriskd_interface_matches_selector(const char *, const char *);
bool asteriskd_interface_name_valid(const char *);
bool asteriskd_interface_base_name(const char *, char [ASTERISKD_MAX_INTERFACE_NAME]);

struct asteriskd_runtime_directory {
    int fd;
    bool owned;
    uint64_t device;
    uint64_t inode;
};

struct asteriskd_loaded_config {
    struct asteriskd_config config;
    struct asteriskd_runtime_directory directory;
    int config_fd;
    bool config_fd_owned;
};

int asteriskd_config_load(const char *, struct asteriskd_loaded_config *, char *, size_t);
void asteriskd_loaded_config_release(struct asteriskd_loaded_config *);
void asteriskd_runtime_directory_release(struct asteriskd_runtime_directory *);
int asteriskd_runtime_directory_open(
    const char *, struct asteriskd_runtime_directory *, char *, size_t);
bool asteriskd_mode_is_executable(uint32_t);

enum asteriskd_capability_tool_kind {
    ASTERISKD_CAPABILITY_TOOL_NONE,
    ASTERISKD_CAPABILITY_TOOL_LIVE_POLICY,
    ASTERISKD_CAPABILITY_TOOL_KSUD,
};

struct asteriskd_platform_capability_backend {
    void *context;
    int (*find_on_path)(void *, const char *, char *, size_t);
    int (*inspect_executable)(void *, const char *, bool *, bool *);
    int (*execute)(void *, const char *const *, char *, size_t, int *);
};

struct asteriskd_platform_capability_result {
    bool required;
    bool partial_application;
    enum asteriskd_capability_tool_kind tool_kind;
    char tool_path[ASTERISKD_MAX_PATH];
    size_t applied_rule_count;
};

int asteriskd_platform_capability_ensure(
    const struct asteriskd_config *,
    const struct asteriskd_platform_capability_backend *,
    struct asteriskd_platform_capability_result *, char *, size_t);

#endif
