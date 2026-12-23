// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_CORE_POLICY_H
#define ASTERISKD_CORE_POLICY_H

#include "core/config.h"

// parse_uid_array guarantees sorted, unique UIDs in [0, INT32_MAX].
// Forced bypasses are separate in OUTPUT and both helper protocols. Only
// the complement used for routing needs them merged into the exclusion list.
struct asteriskd_uid_cursor {
    size_t listed, system, bypass;
    bool include_bypass;
};

static inline bool asteriskd_uid_next(const struct asteriskd_config *config,
    struct asteriskd_uid_cursor *cursor, uint32_t *value) {
    static const uint32_t system_uids[] = {0U, 1052U};
    bool whitelist = config->app_policy_mode == ASTERISKD_APP_POLICY_WHITELIST;
    size_t count = config->app_policy_mode == ASTERISKD_APP_POLICY_GLOBAL ? 0U : config->uid_count;
    for (;;) {
        uint32_t listed = cursor->listed < count ? config->uids[cursor->listed] : UINT32_MAX;
        uint32_t extra = whitelist && cursor->system < sizeof(system_uids) / sizeof(system_uids[0])
            ? system_uids[cursor->system] : UINT32_MAX;
        uint32_t uid = listed < extra ? listed : extra;
        if (uid == UINT32_MAX && !cursor->include_bypass) return false;
        uint32_t bypass = cursor->bypass < config->bypass_uid_count
            ? config->bypass_uids[cursor->bypass] : UINT32_MAX;
        if (bypass < uid) uid = bypass;
        if (uid == UINT32_MAX) return false;
        if (uid == listed) ++cursor->listed;
        if (uid == extra) ++cursor->system;
        if (uid == bypass) {
            ++cursor->bypass;
            if (!cursor->include_bypass) continue;
        }
        *value = uid;
        return true;
    }
}

#endif
