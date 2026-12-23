// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_SERVICE_SERVICE_H
#define ASTERISKD_SERVICE_SERVICE_H

#include "asteriskd.h"

#define ASTERISKD_MAX_CRON_EXPRESSION 256U
#define ASTERISKD_MAX_WIFI_IDENTIFIERS 64U
#define ASTERISKD_MAX_WIFI_SSID_BYTES 32U

struct asteriskd_cron_expression {
    uint64_t minutes;
    uint32_t hours;
    uint32_t days_of_month;
    uint16_t months;
    uint8_t days_of_week;
    bool any_day_of_month;
    bool any_day_of_week;
};

int asteriskd_cron_parse(const char *, struct asteriskd_cron_expression *);
int asteriskd_cron_next(
    const struct asteriskd_cron_expression *, time_t, time_t *);
int asteriskd_cron_latest_between(
    const struct asteriskd_cron_expression *, time_t, time_t, time_t *);

enum asteriskd_service_action {
    ASTERISKD_SERVICE_ACTION_NONE,
    ASTERISKD_SERVICE_ACTION_START,
    ASTERISKD_SERVICE_ACTION_STOP,
    ASTERISKD_SERVICE_ACTION_SHUTDOWN,
};

enum asteriskd_wifi_transition {
    ASTERISKD_WIFI_TRANSITION_BASELINE_CONNECTED,
    ASTERISKD_WIFI_TRANSITION_BASELINE_DISCONNECTED,
    ASTERISKD_WIFI_TRANSITION_CONNECTED,
    ASTERISKD_WIFI_TRANSITION_ROAMED,
    ASTERISKD_WIFI_TRANSITION_DISCONNECTED,
};

struct asteriskd_wifi_identity {
    bool has_ssid;
    unsigned char ssid[ASTERISKD_MAX_WIFI_SSID_BYTES];
    size_t ssid_length;
    bool has_bssid;
    uint8_t bssid[6U];
};

struct asteriskd_wifi_ssid_config {
    unsigned char bytes[ASTERISKD_MAX_WIFI_SSID_BYTES];
    uint8_t length;
};

struct asteriskd_wifi_rule_config {
    bool enabled;
    struct asteriskd_wifi_ssid_config ssids[ASTERISKD_MAX_WIFI_IDENTIFIERS];
    size_t ssid_count;
    uint8_t bssids[ASTERISKD_MAX_WIFI_IDENTIFIERS][6U];
    size_t bssid_count;
};

struct asteriskd_schedule_control_config {
    bool enabled;
    struct asteriskd_cron_expression start;
    struct asteriskd_cron_expression stop;
};

struct asteriskd_wifi_control_config {
    bool enabled;
    struct asteriskd_wifi_rule_config connect_start;
    struct asteriskd_wifi_rule_config connect_stop;
    struct asteriskd_wifi_rule_config disconnect_start;
    struct asteriskd_wifi_rule_config disconnect_stop;
};

struct asteriskd_keyguard_control_config {
    bool enabled, lock_start, lock_stop, unlock_start, unlock_stop;
};

struct asteriskd_service_control_config {
    bool enabled;
    struct asteriskd_schedule_control_config schedule;
    struct asteriskd_wifi_control_config wifi;
    struct asteriskd_keyguard_control_config keyguard;
};

struct asteriskd_service_control_runtime {
    const struct asteriskd_service_control_config *config;
    struct asteriskd_wifi_identity previous_wifi;
    bool keyguard_event_received;
    bool keyguard_locked;
    bool wifi_baseline_established;
    bool wifi_connected;
    bool desired_running;
    time_t last_evaluated_time;
};

void asteriskd_service_control_init(
    struct asteriskd_service_control_runtime *,
    const struct asteriskd_service_control_config *, bool, time_t);
void asteriskd_service_control_set_service_running(
    struct asteriskd_service_control_runtime *, bool);
enum asteriskd_service_action asteriskd_service_control_on_keyguard(
    struct asteriskd_service_control_runtime *, bool locked, bool baseline);
enum asteriskd_service_action asteriskd_service_control_on_wifi(
    struct asteriskd_service_control_runtime *,
    enum asteriskd_wifi_transition,
    const struct asteriskd_wifi_identity *);
enum asteriskd_service_action asteriskd_service_control_on_boot_wifi(
    struct asteriskd_service_control_runtime *,
    enum asteriskd_wifi_transition,
    const struct asteriskd_wifi_identity *);
enum asteriskd_service_action asteriskd_service_control_reconcile_time(
    struct asteriskd_service_control_runtime *, time_t);

struct asteriskd_wifi_monitor {
    int fd;
    uint16_t family_id;
    uint32_t sequence;
    struct asteriskd_wifi_identity baseline_identity;
    uint64_t debounce_deadline_milliseconds;
    unsigned int association_retry_count;
    bool baseline_connected;
    bool debounce_armed;
    bool integrity_lost;
    bool opened;
};

int asteriskd_wifi_monitor_open(struct asteriskd_wifi_monitor *, char *, size_t);
int asteriskd_wifi_monitor_fd(const struct asteriskd_wifi_monitor *);
int asteriskd_wifi_monitor_baseline(
    const struct asteriskd_wifi_monitor *, enum asteriskd_wifi_transition *,
    struct asteriskd_wifi_identity *);
bool asteriskd_wifi_identity_equal(
    const struct asteriskd_wifi_identity *, const struct asteriskd_wifi_identity *);
int asteriskd_wifi_monitor_handle(struct asteriskd_wifi_monitor *, char *, size_t);
bool asteriskd_wifi_monitor_next_deadline(
    const struct asteriskd_wifi_monitor *, uint64_t *);
int asteriskd_wifi_monitor_take_reconcile(
    struct asteriskd_wifi_monitor *, uint64_t, enum asteriskd_wifi_transition *,
    struct asteriskd_wifi_identity *, bool *, char *, size_t);
void asteriskd_wifi_monitor_close(struct asteriskd_wifi_monitor *);

#endif
