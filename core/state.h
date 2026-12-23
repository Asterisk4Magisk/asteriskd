// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_CORE_STATE_H
#define ASTERISKD_CORE_STATE_H

#include "process/process.h"

#define ASTERISKD_STATE_VERSION 2U
#define ASTERISKD_MAX_STATE_MESSAGE 4096U
#define ASTERISKD_STATE_OK 0
#define ASTERISKD_STATE_INVALID (-20)
#define ASTERISKD_STATE_IO (-22)
#define ASTERISKD_STATE_NO_MEMORY (-23)

struct asteriskd_state_children {
    bool core_present;
    struct asteriskd_child_identity core;
    bool helper_present;
    struct asteriskd_child_identity helper;
};

struct asteriskd_state_matcher {
    bool configured;
    bool active;
};

struct asteriskd_state_rules {
    bool active;
    uint64_t generation;
    uint32_t categories;
};

struct asteriskd_state_failure {
    bool present;
    enum asteriskd_failure_code code;
    enum asteriskd_component component;
    char message[ASTERISKD_MAX_STATE_MESSAGE];
    bool has_exit_code;
    int exit_code;
    bool has_signal;
    int signal;
};

struct asteriskd_state_document {
    uint32_t schema_version;
    enum asteriskd_phase phase;
    enum asteriskd_owner owner;
    enum asteriskd_core_type core_type;
    enum asteriskd_mode mode;
    struct asteriskd_state_children children;
    struct asteriskd_state_matcher matcher;
    struct asteriskd_state_rules rules;
    struct asteriskd_state_failure failure;
    bool initialized;
};

struct asteriskd_state_store {
    struct asteriskd_runtime_directory directory;
    char file_name[ASTERISKD_MAX_PATH];
};

int asteriskd_state_document_init(
    struct asteriskd_state_document *, enum asteriskd_owner, enum asteriskd_core_type, enum asteriskd_mode);
void asteriskd_state_document_destroy(struct asteriskd_state_document *);
int asteriskd_state_set_phase(struct asteriskd_state_document *, enum asteriskd_phase);
int asteriskd_state_set_child(
    struct asteriskd_state_document *, const struct asteriskd_child_identity *, char *, size_t);
int asteriskd_state_clear_child(struct asteriskd_state_document *, enum asteriskd_child_role);
int asteriskd_state_set_matcher(struct asteriskd_state_document *, bool, bool);
int asteriskd_state_set_rules(struct asteriskd_state_document *, bool, uint64_t, uint32_t);
int asteriskd_state_set_failure(
    struct asteriskd_state_document *, enum asteriskd_failure_code, enum asteriskd_component,
    const char *, bool, int, bool, int, char *, size_t);
void asteriskd_state_clear_failure(struct asteriskd_state_document *);
int asteriskd_state_mark_stopped(struct asteriskd_state_document *, char *, size_t);
bool asteriskd_state_is_stopped(const struct asteriskd_state_document *);
int asteriskd_state_store_init(
    struct asteriskd_state_store *, const char *, char *, size_t);
int asteriskd_state_store_save(
    struct asteriskd_state_store *, const struct asteriskd_state_document *, char *, size_t);
void asteriskd_state_store_close(struct asteriskd_state_store *);

#endif
