// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_CORE_TEXT_H
#define ASTERISKD_CORE_TEXT_H

#include "core/config.h"

struct asteriskd_anonymous_document {
    unsigned char *bytes;
    size_t length;
};

/* Document text writer (core/text.c). Failures latch into result. */
struct asteriskd_text_writer {
    unsigned char *bytes;
    size_t length;
    size_t capacity;
    int result;
};
int asteriskd_text_writer_policy(struct asteriskd_text_writer *, const struct asteriskd_config *);
void asteriskd_text_writer_literal(struct asteriskd_text_writer *, const char *);
void asteriskd_text_writer_format(struct asteriskd_text_writer *, const char *, ...)
    __attribute__((format(printf, 2, 3)));
void asteriskd_text_writer_json_string(struct asteriskd_text_writer *, const char *);
void asteriskd_text_writer_yaml_string(struct asteriskd_text_writer *, const char *);
int asteriskd_text_writer_take(
    struct asteriskd_text_writer *, struct asteriskd_anonymous_document *);

#endif
