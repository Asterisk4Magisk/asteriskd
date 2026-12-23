// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "rules/rules.h"

bool asteriskd_hotspot_tc_enabled(const struct asteriskd_config *config) {
    return config->hotspot_interface_count != 0U &&
        (config->mode != ASTERISKD_MODE_EBPF || config->enable_fake_icmp);
}

bool asteriskd_hotspot_interface_selected(const struct asteriskd_config *config, const char *name) {
    for (size_t i = 0U; i < config->hotspot_interface_count; ++i) {
        if (asteriskd_interface_matches_selector(name, config->hotspot_interfaces[i])) return true;
    }
    return false;
}
