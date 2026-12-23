// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_CORE_MODEL_H
#define ASTERISKD_CORE_MODEL_H

#include "asteriskd.h"

enum asteriskd_owner {
    ASTERISKD_OWNER_NG,
    ASTERISKD_OWNER_BOX,
    ASTERISKD_OWNER_META,
    ASTERISKD_OWNER_COUNT,
};

enum asteriskd_core_type {
    ASTERISKD_CORE_XRAY,
    ASTERISKD_CORE_SING_BOX,
    ASTERISKD_CORE_MIHOMO,
    ASTERISKD_CORE_COUNT,
};

enum asteriskd_mode {
    ASTERISKD_MODE_TPROXY,
    ASTERISKD_MODE_TUN,
    ASTERISKD_MODE_TUN2SOCKS,
    ASTERISKD_MODE_BPF2SOCKS,
    ASTERISKD_MODE_EBPF,
    ASTERISKD_MODE_COUNT,
};

// Supported TUN and eBPF cores own traffic policy and its lifecycle.
static inline bool asteriskd_mode_core_managed(enum asteriskd_mode mode) {
    return mode == ASTERISKD_MODE_TUN || mode == ASTERISKD_MODE_EBPF;
}

enum asteriskd_child_role {
    ASTERISKD_CHILD_CORE,
    ASTERISKD_CHILD_HELPER,
};

enum asteriskd_phase {
    ASTERISKD_PHASE_VALIDATING,
    ASTERISKD_PHASE_ACQUIRING,
    ASTERISKD_PHASE_STARTING,
    ASTERISKD_PHASE_APPLYING_RULES,
    ASTERISKD_PHASE_RUNNING,
    ASTERISKD_PHASE_STOPPING,
    ASTERISKD_PHASE_STOPPED,
    ASTERISKD_PHASE_FAILED,
    ASTERISKD_PHASE_PAUSED,
    ASTERISKD_PHASE_COUNT,
};

enum asteriskd_child_type {
    ASTERISKD_CHILD_TYPE_XRAY,
    ASTERISKD_CHILD_TYPE_SING_BOX,
    ASTERISKD_CHILD_TYPE_MIHOMO,
    ASTERISKD_CHILD_TYPE_HEV_SOCKS5_TUNNEL,
    ASTERISKD_CHILD_TYPE_BPF2SOCKS,
    ASTERISKD_CHILD_TYPE_COUNT,
};

enum asteriskd_component {
    ASTERISKD_COMPONENT_RUNTIME,
    ASTERISKD_COMPONENT_CORE,
    ASTERISKD_COMPONENT_HELPER,
    ASTERISKD_COMPONENT_MATCHER,
    ASTERISKD_COMPONENT_RULES,
    ASTERISKD_COMPONENT_NETWORK,
    ASTERISKD_COMPONENT_STATE,
    ASTERISKD_COMPONENT_LOG,
    ASTERISKD_COMPONENT_CONTROL,
    ASTERISKD_COMPONENT_COUNT,
};

enum asteriskd_failure_code {
    ASTERISKD_FAILURE_START_FAILED,
    ASTERISKD_FAILURE_READINESS_TIMEOUT,
    ASTERISKD_FAILURE_CHILD_EXITED,
    ASTERISKD_FAILURE_IO_ERROR,
    ASTERISKD_FAILURE_STOP_FAILED,
    ASTERISKD_FAILURE_INTERNAL_ERROR,
    ASTERISKD_FAILURE_CODE_COUNT,
};

enum asteriskd_rule_category {
    ASTERISKD_RULE_CATEGORY_TPROXY,
    ASTERISKD_RULE_CATEGORY_ROUTING,
    ASTERISKD_RULE_CATEGORY_DNS,
    ASTERISKD_RULE_CATEGORY_FAKE_DNS,
    ASTERISKD_RULE_CATEGORY_LOCAL_BYPASS,
    ASTERISKD_RULE_CATEGORY_HOTSPOT,
    ASTERISKD_RULE_CATEGORY_TC,
    ASTERISKD_RULE_CATEGORY_BPF,
    ASTERISKD_RULE_CATEGORY_IPV6_GUARD,
    ASTERISKD_RULE_CATEGORY_COUNT,
};
#define ASTERISKD_RULE_CATEGORY_BIT(category) (UINT32_C(1) << (unsigned int)(category))
#define ASTERISKD_RULE_CATEGORY_ALL \
    ((UINT32_C(1) << (unsigned int)ASTERISKD_RULE_CATEGORY_COUNT) - UINT32_C(1))

extern const char *const asteriskd_owner_names[ASTERISKD_OWNER_COUNT];
extern const char *const asteriskd_core_names[ASTERISKD_CORE_COUNT];
extern const char *const asteriskd_mode_names[ASTERISKD_MODE_COUNT];
extern const char *const asteriskd_phase_names[ASTERISKD_PHASE_COUNT];
extern const char *const asteriskd_component_names[ASTERISKD_COMPONENT_COUNT];
extern const char *const asteriskd_failure_names[ASTERISKD_FAILURE_CODE_COUNT];
extern const char *const asteriskd_category_names[ASTERISKD_RULE_CATEGORY_COUNT];

bool asteriskd_owner_core_valid(enum asteriskd_owner, enum asteriskd_core_type);
bool asteriskd_combination_supported(enum asteriskd_owner, enum asteriskd_core_type, enum asteriskd_mode);
const char *asteriskd_mode_name(enum asteriskd_mode);
const char *asteriskd_failure_code_name(enum asteriskd_failure_code);

#endif
