// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "core/model.h"

const char *const asteriskd_phase_names[] = {
    "validating", "acquiring", "starting", "applying-rules",
    "running", "stopping", "stopped", "failed", "paused",
};

const char *const asteriskd_owner_names[] = {"asteriskng", "asteriskbox", "asteriskmeta"};
const char *const asteriskd_core_names[] = {"xray", "sing-box", "mihomo"};
const char *const asteriskd_mode_names[] = {"tproxy", "tun", "tun2socks", "bpf2socks", "ebpf"};
const char *const asteriskd_component_names[] = {
    "runtime", "core", "helper", "matcher", "rules", "network", "state", "log", "control",
};
const char *const asteriskd_failure_names[] = {
    "start_failed", "readiness_timeout", "child_exited", "io_error", "stop_failed", "internal_error",
};
const char *const asteriskd_category_names[] = {
    "tproxy", "routing", "dns", "fake-dns", "local-bypass", "hotspot", "tc", "bpf", "ipv6-guard",
};

bool asteriskd_owner_core_valid(enum asteriskd_owner owner, enum asteriskd_core_type core) {
    return (owner == ASTERISKD_OWNER_NG && core == ASTERISKD_CORE_XRAY) ||
        (owner == ASTERISKD_OWNER_BOX && core == ASTERISKD_CORE_SING_BOX) ||
        (owner == ASTERISKD_OWNER_META && core == ASTERISKD_CORE_MIHOMO);
}

bool asteriskd_combination_supported(
    enum asteriskd_owner owner,
    enum asteriskd_core_type core,
    enum asteriskd_mode mode) {
    if (!asteriskd_owner_core_valid(owner, core) || mode < 0 || mode > ASTERISKD_MODE_EBPF) return false;
    if (owner == ASTERISKD_OWNER_BOX) return true;
    if (owner == ASTERISKD_OWNER_NG) {
        return mode == ASTERISKD_MODE_TPROXY || mode == ASTERISKD_MODE_TUN2SOCKS ||
            mode == ASTERISKD_MODE_BPF2SOCKS;
    }
    return mode != ASTERISKD_MODE_EBPF;
}

const char *asteriskd_mode_name(enum asteriskd_mode mode) {
    return (size_t)mode < ASTERISKD_MODE_COUNT
        ? asteriskd_mode_names[mode] : "invalid";
}

const char *asteriskd_failure_code_name(enum asteriskd_failure_code code) {
    return (size_t)code < ASTERISKD_FAILURE_CODE_COUNT
        ? asteriskd_failure_names[code] : "invalid";
}
