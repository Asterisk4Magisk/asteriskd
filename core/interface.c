// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "core/config.h"

#include <string.h>

// xtables counts the optional trailing '+' and the terminating NUL in IFNAMSIZ.
#define ASTERISKD_INTERFACE_SELECTOR_SIZE 16U

static bool interface_name_valid(const char *name, size_t capacity) {
    if (name == NULL) return false;
    size_t length = strnlen(name, capacity);
    if (length == 0U || length >= capacity ||
        strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return false;
    for (size_t index = 0U; index < length; ++index) {
        unsigned char byte = (unsigned char)name[index];
        if (byte <= ' ' || byte == 0x7fU || byte == '/') return false;
    }
    return true;
}

bool asteriskd_interface_selector_valid(const char *selector) {
    // The same token must survive the supervisor's unquoted rule batches.
    return interface_name_valid(selector, ASTERISKD_INTERFACE_SELECTOR_SIZE) &&
        strcmp(selector, "+") != 0 && strpbrk(selector, "\"'\\") == NULL;
}

bool asteriskd_interface_matches_selector(const char *name, const char *selector) {
    if (name == NULL || selector == NULL) return false;
    size_t length = strnlen(selector, ASTERISKD_INTERFACE_SELECTOR_SIZE);
    if (length == 0U || length >= ASTERISKD_INTERFACE_SELECTOR_SIZE) return false;
    return selector[length - 1U] == '+' ?
        length > 1U && strncmp(name, selector, length - 1U) == 0 : strcmp(name, selector) == 0;
}

bool asteriskd_interface_name_valid(const char *name) {
    return interface_name_valid(name, ASTERISKD_MAX_INTERFACE_NAME);
}

bool asteriskd_interface_base_name(const char *label, char name[ASTERISKD_MAX_INTERFACE_NAME]) {
    // getifaddrs may report an IPv4 address label such as wlan0:1.
    if (asteriskd_copy_string(name, ASTERISKD_MAX_INTERFACE_NAME, label) != 0) return false;
    char *alias = strchr(name, ':');
    if (alias != NULL) *alias = '\0';
    return asteriskd_interface_name_valid(name);
}

bool asteriskd_interface_tracked(const struct asteriskd_config *config, const char *name) {
    if (asteriskd_mode_core_managed(config->mode) || strcmp(name, "all") == 0 ||
        strcmp(name, "default") == 0 || strcmp(name, "lo") == 0) return false;
    for (size_t index = 0U; index < config->ignored_interface_count; ++index) {
        if (asteriskd_interface_matches_selector(
                name, config->ignored_interfaces[index])) return false;
    }
    for (size_t index = 0U; index < config->virtual_interface_count; ++index) {
        if (strcmp(name, config->virtual_interfaces[index]) == 0) return false;
    }
    return true;
}
