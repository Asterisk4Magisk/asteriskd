// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef _WIN32
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include "core/state.h"

#include <errno.h>
#include <limits.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

static const char *const child_role_names[] = {"core", "helper"};
static const char *const child_type_names[] = {
    "xray", "sing-box", "mihomo", "hev-socks5-tunnel", "bpf2socks",
};
static bool bytes_are_zero(const void *bytes, size_t length) {
    const unsigned char *cursor = bytes;
    for (size_t index = 0U; index < length; ++index) {
        if (cursor[index] != 0U) return false;
    }
    return true;
}

static bool child_identity_is_zero(const struct asteriskd_child_identity *child) {
    return child->role == 0 && child->type == 0 && child->pid == 0 &&
        child->process_group_id == 0 && child->start_time_ticks == 0U &&
        child->exe_device == 0U && child->exe_inode == 0U && child->argc == 0U &&
        bytes_are_zero(child->argv, sizeof(child->argv));
}

static bool child_type_matches_core(enum asteriskd_child_type type, enum asteriskd_core_type core) {
    return (type == ASTERISKD_CHILD_TYPE_XRAY && core == ASTERISKD_CORE_XRAY) ||
        (type == ASTERISKD_CHILD_TYPE_SING_BOX && core == ASTERISKD_CORE_SING_BOX) ||
        (type == ASTERISKD_CHILD_TYPE_MIHOMO && core == ASTERISKD_CORE_MIHOMO);
}

static bool child_valid(
    const struct asteriskd_state_document *document,
    const struct asteriskd_child_identity *child,
    enum asteriskd_child_role slot) {
    if (child == NULL || (slot != ASTERISKD_CHILD_CORE && slot != ASTERISKD_CHILD_HELPER) ||
        child->role != slot || child->type < 0 || child->type >= ASTERISKD_CHILD_TYPE_COUNT ||
        child->pid <= 0 || child->process_group_id != child->pid || child->start_time_ticks == 0U ||
        child->exe_inode == 0U || child->argc == 0U || child->argc > ASTERISKD_MAX_CHILD_ARGV) return false;
    for (size_t index = 0U; index < child->argc; ++index) {
        size_t length = strnlen(child->argv[index], ASTERISKD_MAX_CHILD_ARG);
        if (length == 0U || length >= ASTERISKD_MAX_CHILD_ARG) return false;
    }
    if (slot == ASTERISKD_CHILD_CORE) return child_type_matches_core(child->type, document->core_type);
    if (document->mode == ASTERISKD_MODE_TUN2SOCKS) {
        return child->type == ASTERISKD_CHILD_TYPE_HEV_SOCKS5_TUNNEL;
    }
    if (document->mode == ASTERISKD_MODE_BPF2SOCKS) return child->type == ASTERISKD_CHILD_TYPE_BPF2SOCKS;
    return false;
}

static bool failure_valid(const struct asteriskd_state_failure *failure) {
    if (!failure->present) {
        return failure->code == 0 && failure->component == 0 &&
            bytes_are_zero(failure->message, sizeof(failure->message)) &&
            !failure->has_exit_code && failure->exit_code == 0 &&
            !failure->has_signal && failure->signal == 0;
    }
    if (failure->code < 0 || failure->code >= ASTERISKD_FAILURE_CODE_COUNT ||
        failure->component < 0 || failure->component >= ASTERISKD_COMPONENT_COUNT ||
        failure->message[0] == '\0' ||
        strnlen(failure->message, sizeof(failure->message)) >= sizeof(failure->message)) return false;
    if ((!failure->has_exit_code && failure->exit_code != 0) ||
        (!failure->has_signal && failure->signal != 0)) return false;
    if (failure->code == ASTERISKD_FAILURE_CHILD_EXITED) {
        return failure->has_exit_code != failure->has_signal &&
            (!failure->has_exit_code || failure->exit_code >= 0) &&
            (!failure->has_signal || failure->signal > 0);
    }
    return !failure->has_exit_code && !failure->has_signal;
}

static bool document_valid(const struct asteriskd_state_document *document) {
    if (document == NULL || !document->initialized || document->schema_version != ASTERISKD_STATE_VERSION ||
        document->phase < 0 || document->phase >= ASTERISKD_PHASE_COUNT ||
        document->owner < 0 || document->owner > ASTERISKD_OWNER_META ||
        document->core_type < 0 || document->core_type > ASTERISKD_CORE_MIHOMO ||
        document->mode < 0 || document->mode > ASTERISKD_MODE_EBPF ||
        !asteriskd_owner_core_valid(document->owner, document->core_type) ||
        !failure_valid(&document->failure) ||
        (document->matcher.active && !document->matcher.configured) ||
        (document->matcher.configured &&
         document->mode != ASTERISKD_MODE_TPROXY &&
         document->mode != ASTERISKD_MODE_TUN2SOCKS) ||
        (document->rules.categories & ~ASTERISKD_RULE_CATEGORY_ALL) != 0U) return false;
    if (document->children.core_present &&
        !child_valid(document, &document->children.core, ASTERISKD_CHILD_CORE)) return false;
    if (!document->children.core_present && !child_identity_is_zero(&document->children.core)) return false;
    if (document->children.helper_present &&
        !child_valid(document, &document->children.helper, ASTERISKD_CHILD_HELPER)) return false;
    if (!document->children.helper_present && !child_identity_is_zero(&document->children.helper)) return false;
    if (document->children.helper_present !=
        (document->mode == ASTERISKD_MODE_TUN2SOCKS || document->mode == ASTERISKD_MODE_BPF2SOCKS) &&
        document->phase == ASTERISKD_PHASE_RUNNING) return false;
    if (document->phase == ASTERISKD_PHASE_RUNNING && !document->children.core_present) return false;
    if (document->phase == ASTERISKD_PHASE_RUNNING &&
        (document->failure.present ||
         (!asteriskd_mode_core_managed(document->mode) && !document->rules.active) ||
         (document->matcher.configured && !document->matcher.active))) return false;
    if (document->phase == ASTERISKD_PHASE_FAILED && !document->failure.present) return false;
    if (document->phase == ASTERISKD_PHASE_PAUSED &&
        (asteriskd_mode_core_managed(document->mode) || !document->children.core_present ||
         document->failure.present || document->rules.active ||
         document->children.helper_present != (document->mode == ASTERISKD_MODE_TUN2SOCKS) ||
         (document->matcher.configured && !document->matcher.active))) return false;
    if (!document->rules.active &&
        (document->rules.generation != 0U || document->rules.categories != 0U)) return false;
    if (document->rules.active &&
        (document->rules.generation == 0U || document->rules.categories == 0U)) return false;
    if (asteriskd_mode_core_managed(document->mode) &&
        (document->matcher.configured || document->matcher.active || document->rules.active ||
         document->rules.generation != 0U || document->rules.categories != 0U ||
         document->children.helper_present)) return false;
    if (document->mode == ASTERISKD_MODE_EBPF && document->children.core_present &&
        (document->owner != ASTERISKD_OWNER_BOX ||
         document->core_type != ASTERISKD_CORE_SING_BOX)) return false;
    if (document->owner == ASTERISKD_OWNER_BOX &&
        document->core_type == ASTERISKD_CORE_SING_BOX && document->mode == ASTERISKD_MODE_EBPF) {
        if (document->children.helper_present ||
            document->matcher.configured || document->matcher.active || document->rules.active ||
            document->rules.generation != 0U || document->rules.categories != 0U) return false;
    }
    if (document->phase == ASTERISKD_PHASE_STOPPED &&
        (document->children.core_present || document->children.helper_present || document->matcher.active ||
         document->rules.active || document->rules.generation != 0U ||
         document->rules.categories != 0U)) return false;
    return true;
}

int asteriskd_state_document_init(
    struct asteriskd_state_document *document,
    enum asteriskd_owner owner,
    enum asteriskd_core_type core,
    enum asteriskd_mode mode) {
    if (document == NULL) return ASTERISKD_STATE_INVALID;
    memset(document, 0, sizeof(*document));
    if (owner < 0 || owner > ASTERISKD_OWNER_META || core < 0 || core > ASTERISKD_CORE_MIHOMO ||
        mode < 0 || mode > ASTERISKD_MODE_EBPF || !asteriskd_owner_core_valid(owner, core)) {
        return ASTERISKD_STATE_INVALID;
    }
    document->schema_version = ASTERISKD_STATE_VERSION;
    document->phase = ASTERISKD_PHASE_STOPPED;
    document->owner = owner;
    document->core_type = core;
    document->mode = mode;
    document->initialized = true;
    return ASTERISKD_STATE_OK;
}

void asteriskd_state_document_destroy(struct asteriskd_state_document *document) {
    if (document == NULL) return;
    memset(document, 0, sizeof(*document));
}

int asteriskd_state_set_phase(struct asteriskd_state_document *document, enum asteriskd_phase phase) {
    if (document == NULL || !document->initialized || phase < 0 || phase >= ASTERISKD_PHASE_COUNT) {
        return ASTERISKD_STATE_INVALID;
    }
    document->phase = phase;
    return ASTERISKD_STATE_OK;
}

int asteriskd_state_set_child(
    struct asteriskd_state_document *document,
    const struct asteriskd_child_identity *child,
    char *error,
    size_t error_size) {
    if (document == NULL || !document->initialized || child == NULL ||
        !child_valid(document, child, child->role)) {
        asteriskd_error_format(error, error_size, "invalid child identity");
        return ASTERISKD_STATE_INVALID;
    }
    if (child->role == ASTERISKD_CHILD_CORE) {
        document->children.core = *child;
        document->children.core_present = true;
    } else {
        document->children.helper = *child;
        document->children.helper_present = true;
    }
    return ASTERISKD_STATE_OK;
}

int asteriskd_state_clear_child(
    struct asteriskd_state_document *document,
    enum asteriskd_child_role role) {
    if (document == NULL || !document->initialized ||
        (role != ASTERISKD_CHILD_CORE && role != ASTERISKD_CHILD_HELPER)) return ASTERISKD_STATE_INVALID;
    if (role == ASTERISKD_CHILD_CORE) {
        memset(&document->children.core, 0, sizeof(document->children.core));
        document->children.core_present = false;
    } else {
        memset(&document->children.helper, 0, sizeof(document->children.helper));
        document->children.helper_present = false;
    }
    return ASTERISKD_STATE_OK;
}

int asteriskd_state_set_matcher(
    struct asteriskd_state_document *document,
    bool configured,
    bool active) {
    if (document == NULL || !document->initialized || active > configured ||
        (configured && !(document->mode == ASTERISKD_MODE_TPROXY ||
                         document->mode == ASTERISKD_MODE_TUN2SOCKS))) return ASTERISKD_STATE_INVALID;
    document->matcher.configured = configured;
    document->matcher.active = active;
    return ASTERISKD_STATE_OK;
}

int asteriskd_state_set_rules(
    struct asteriskd_state_document *document,
    bool active,
    uint64_t generation,
    uint32_t categories) {
    if (document == NULL || !document->initialized ||
        (categories & ~ASTERISKD_RULE_CATEGORY_ALL) != 0U ||
        (!active && (generation != 0U || categories != 0U)) ||
        (active && (generation == 0U || categories == 0U)) ||
        (asteriskd_mode_core_managed(document->mode) && active)) return ASTERISKD_STATE_INVALID;
    document->rules.active = active;
    document->rules.generation = generation;
    document->rules.categories = categories;
    return ASTERISKD_STATE_OK;
}

int asteriskd_state_set_failure(
    struct asteriskd_state_document *document,
    enum asteriskd_failure_code code,
    enum asteriskd_component component,
    const char *message,
    bool has_exit_code,
    int exit_code,
    bool has_signal,
    int signal_value,
    char *error,
    size_t error_size) {
    if (document == NULL || !document->initialized || code < 0 || code >= ASTERISKD_FAILURE_CODE_COUNT ||
        component < 0 || component >= ASTERISKD_COMPONENT_COUNT || message == NULL || message[0] == '\0' ||
        strnlen(message, ASTERISKD_MAX_STATE_MESSAGE) >= ASTERISKD_MAX_STATE_MESSAGE) {
        asteriskd_error_format(error, error_size, "invalid failure summary");
        return ASTERISKD_STATE_INVALID;
    }
    struct asteriskd_state_failure failure;
    memset(&failure, 0, sizeof(failure));
    failure.present = true;
    failure.code = code;
    failure.component = component;
    (void)snprintf(failure.message, sizeof(failure.message), "%s", message);
    failure.has_exit_code = has_exit_code;
    failure.exit_code = has_exit_code ? exit_code : 0;
    failure.has_signal = has_signal;
    failure.signal = has_signal ? signal_value : 0;
    if (!failure_valid(&failure)) {
        asteriskd_error_format(error, error_size, "invalid failure process result");
        return ASTERISKD_STATE_INVALID;
    }
    document->failure = failure;
    return ASTERISKD_STATE_OK;
}

void asteriskd_state_clear_failure(struct asteriskd_state_document *document) {
    if (document != NULL && document->initialized) memset(&document->failure, 0, sizeof(document->failure));
}

int asteriskd_state_mark_stopped(
    struct asteriskd_state_document *document,
    char *error,
    size_t error_size) {
    if (document == NULL || !document->initialized || document->children.core_present ||
        document->children.helper_present || document->matcher.active || document->rules.active ||
        document->rules.generation != 0U || document->rules.categories != 0U) {
        asteriskd_error_format(error, error_size, "live telemetry remains");
        return ASTERISKD_STATE_INVALID;
    }
    enum asteriskd_phase previous = document->phase;
    document->phase = ASTERISKD_PHASE_STOPPED;
    if (!document_valid(document)) {
        document->phase = previous;
        asteriskd_error_format(error, error_size, "invalid stopped state");
        return ASTERISKD_STATE_INVALID;
    }
    asteriskd_error_format(error, error_size, "ok");
    return ASTERISKD_STATE_OK;
}

bool asteriskd_state_is_stopped(const struct asteriskd_state_document *document) {
    return document_valid(document) && document->phase == ASTERISKD_PHASE_STOPPED;
}

static const char *boolean_name(bool value) { return value ? "true" : "false"; }

static void serialize_child(
    struct asteriskd_text_writer *builder,
    bool present,
    const struct asteriskd_child_identity *child) {
    if (!present) {
        asteriskd_text_writer_literal(builder, "null");
        return;
    }
    asteriskd_text_writer_literal(builder, "{\"role\":");
    asteriskd_text_writer_json_string(builder, child_role_names[child->role]);
    asteriskd_text_writer_literal(builder, ",\"type\":");
    asteriskd_text_writer_json_string(builder, child_type_names[child->type]);
    asteriskd_text_writer_format(builder, ",\"pid\":%d,\"processGroupId\":%d,\"startTimeTicks\":%" PRIu64
        ",\"exeDevice\":%" PRIu64 ",\"exeInode\":%" PRIu64 ",\"argv\":[",
        child->pid, child->process_group_id, child->start_time_ticks, child->exe_device, child->exe_inode);
    for (size_t index = 0U; index < child->argc; ++index) {
        if (index != 0U) asteriskd_text_writer_literal(builder, ",");
        asteriskd_text_writer_json_string(builder, child->argv[index]);
    }
    asteriskd_text_writer_literal(builder, "]}");
}

static int state_serialize(
    const struct asteriskd_state_document *document,
    char **out,
    size_t *out_length,
    char *error,
    size_t error_size) {
    if (out != NULL) *out = NULL;
    if (out_length != NULL) *out_length = 0U;
    if (out == NULL || out_length == NULL || !document_valid(document)) {
        asteriskd_error_format(error, error_size, "invalid state document");
        return ASTERISKD_STATE_INVALID;
    }
    struct asteriskd_text_writer builder = {0};
    asteriskd_text_writer_literal(&builder, "{\"schemaVersion\":2,\"phase\":");
    asteriskd_text_writer_json_string(&builder, asteriskd_phase_names[document->phase]);
    asteriskd_text_writer_literal(&builder, ",\"owner\":");
    asteriskd_text_writer_json_string(&builder, asteriskd_owner_names[document->owner]);
    asteriskd_text_writer_literal(&builder, ",\"coreType\":");
    asteriskd_text_writer_json_string(&builder, asteriskd_core_names[document->core_type]);
    asteriskd_text_writer_literal(&builder, ",\"mode\":");
    asteriskd_text_writer_json_string(&builder, asteriskd_mode_names[document->mode]);
    asteriskd_text_writer_literal(&builder, ",\"children\":{\"core\":");
    serialize_child(&builder, document->children.core_present, &document->children.core);
    asteriskd_text_writer_literal(&builder, ",\"helper\":");
    serialize_child(&builder, document->children.helper_present, &document->children.helper);
    asteriskd_text_writer_literal(&builder, "},\"matcher\":{\"configured\":");
    asteriskd_text_writer_literal(&builder, boolean_name(document->matcher.configured));
    asteriskd_text_writer_literal(&builder, ",\"active\":");
    asteriskd_text_writer_literal(&builder, boolean_name(document->matcher.active));
    asteriskd_text_writer_literal(&builder, "},\"rules\":{\"active\":");
    asteriskd_text_writer_literal(&builder, boolean_name(document->rules.active));
    asteriskd_text_writer_format(&builder, ",\"generation\":%" PRIu64 ",\"categories\":[", document->rules.generation);
    bool first = true;
    for (int category = 0; category < (int)ASTERISKD_RULE_CATEGORY_COUNT; ++category) {
        if ((document->rules.categories & ASTERISKD_RULE_CATEGORY_BIT(category)) == 0U) continue;
        if (!first) asteriskd_text_writer_literal(&builder, ",");
        asteriskd_text_writer_json_string(&builder, asteriskd_category_names[category]);
        first = false;
    }
    asteriskd_text_writer_literal(&builder, "]},\"failure\":");
    if (!document->failure.present) {
        asteriskd_text_writer_literal(&builder, "null");
    } else {
        asteriskd_text_writer_literal(&builder, "{\"code\":");
        asteriskd_text_writer_json_string(&builder, asteriskd_failure_names[document->failure.code]);
        asteriskd_text_writer_literal(&builder, ",\"component\":");
        asteriskd_text_writer_json_string(&builder, asteriskd_component_names[document->failure.component]);
        asteriskd_text_writer_literal(&builder, ",\"message\":");
        asteriskd_text_writer_json_string(&builder, document->failure.message);
        asteriskd_text_writer_literal(&builder, ",\"exitCode\":");
        if (document->failure.has_exit_code) asteriskd_text_writer_format(&builder, "%d", document->failure.exit_code);
        else asteriskd_text_writer_literal(&builder, "null");
        asteriskd_text_writer_literal(&builder, ",\"signal\":");
        if (document->failure.has_signal) asteriskd_text_writer_format(&builder, "%d", document->failure.signal);
        else asteriskd_text_writer_literal(&builder, "null");
        asteriskd_text_writer_literal(&builder, "}");
    }
    asteriskd_text_writer_literal(&builder, "}");
    if (builder.result != 0) {
        bool oom = builder.result == ASTERISKD_CONFIG_NO_MEMORY;
        free(builder.bytes);
        asteriskd_error_format(error, error_size, oom ? "out of memory" : "state too large");
        return oom ? ASTERISKD_STATE_NO_MEMORY : ASTERISKD_STATE_INVALID;
    }
    *out = (char *)builder.bytes;
    *out_length = builder.length;
    asteriskd_error_format(error, error_size, "ok");
    return ASTERISKD_STATE_OK;
}

#ifndef _WIN32
static int verify_store_directory(const struct asteriskd_runtime_directory *directory) {
    struct stat info;
    if (fstat(directory->fd, &info) != 0) return ASTERISKD_STATE_IO;
    return S_ISDIR(info.st_mode) && (uint64_t)info.st_dev == directory->device &&
        (uint64_t)info.st_ino == directory->inode ? ASTERISKD_STATE_OK : ASTERISKD_STATE_INVALID;
}
#endif

int asteriskd_state_store_init(
    struct asteriskd_state_store *store,
    const char *path,
    char *error,
    size_t error_size) {
    if (store == NULL) return ASTERISKD_STATE_INVALID;
    memset(store, 0, sizeof(*store));
    if (asteriskd_runtime_directory_open(path, &store->directory, error, error_size) != 0) {
        return ASTERISKD_STATE_IO;
    }
    const char *name = strrchr(path, '/');
    if (name == NULL || store->directory.inode == 0U ||
        strcmp(name + 1, ".") == 0 || strcmp(name + 1, "..") == 0 ||
        asteriskd_copy_string(store->file_name, sizeof(store->file_name), name + 1) != 0) {
        asteriskd_state_store_close(store);
        asteriskd_error_format(error, error_size, "invalid state store arguments");
        return ASTERISKD_STATE_INVALID;
    }
    asteriskd_error_format(error, error_size, "ok");
    return ASTERISKD_STATE_OK;
}

void asteriskd_state_store_close(struct asteriskd_state_store *store) {
    if (store != NULL) asteriskd_runtime_directory_release(&store->directory);
}

#ifndef _WIN32
static int write_all(int fd, const char *bytes, size_t length) {
    size_t offset = 0U;
    while (offset < length) {
        ssize_t count = write(fd, bytes + offset, length - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return ASTERISKD_STATE_IO;
        offset += (size_t)count;
    }
    return ASTERISKD_STATE_OK;
}
#endif

int asteriskd_state_store_save(
    struct asteriskd_state_store *store,
    const struct asteriskd_state_document *state,
    char *error,
    size_t error_size) {
    if (store == NULL || !store->directory.owned) return ASTERISKD_STATE_INVALID;
    char *json = NULL;
    size_t length = 0U;
    int result = state_serialize(state, &json, &length, error, error_size);
    if (result != ASTERISKD_STATE_OK) return result;
#ifndef _WIN32
    result = verify_store_directory(&store->directory);
    if (result == ASTERISKD_STATE_OK) {
        int fd = openat(store->directory.fd, store->file_name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd < 0) {
            free(json);
            asteriskd_error_format(error, error_size, "open state failed");
            return ASTERISKD_STATE_IO;
        }
        struct stat info;
        result = fstat(fd, &info) == 0 && S_ISREG(info.st_mode)
            ? write_all(fd, json, length) : ASTERISKD_STATE_IO;
        if (close(fd) != 0) result = ASTERISKD_STATE_IO;
    }
#else
    result = ASTERISKD_STATE_IO;
#endif
    free(json);
    asteriskd_error_format(error, error_size, result == ASTERISKD_STATE_OK ? "ok" : "state save failed");
    return result;
}
