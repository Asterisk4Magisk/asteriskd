// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#ifndef ASTERISKD_H
#define ASTERISKD_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdatomic.h>
#include <time.h>

#define ASTERISKD_MAX_PATH 512U
#define ASTERISKD_MAX_SECRET_KEY 4096U
#define ASTERISKD_MAX_INTERFACES 64U
#define ASTERISKD_MAX_INTERFACE_NAME 64U
#define ASTERISKD_MAX_CIDR 64U
#define ASTERISKD_MAX_ADDRESSES 256U
#define ASTERISKD_MAX_CHAIN_NAME 29U
#define ASTERISKD_MAX_COMMAND_MARKER 256U
#define ASTERISKD_CONFIG_INVALID (-1)
#define ASTERISKD_CONFIG_UNSUPPORTED_COMBINATION (-2)
#define ASTERISKD_CONFIG_NOT_READY (-3)
#define ASTERISKD_CONFIG_NO_MEMORY (-4)
#define ASTERISKD_CONFIG_IO (-5)
#define ASTERISKD_CONFIG_ADDRESS_LIMIT (-6)

enum asteriskd_file_kind {
    ASTERISKD_FILE_REGULAR,
    ASTERISKD_FILE_DIRECTORY,
    ASTERISKD_FILE_FIFO,
    ASTERISKD_FILE_DEVICE,
    ASTERISKD_FILE_SYMLINK,
    ASTERISKD_FILE_OTHER,
};

/* Shared helpers (core/util.c). Error writers are no-ops for NULL or empty buffers. */
void asteriskd_error_copy(char *error, size_t error_size, const char *message);
void asteriskd_error_format(char *error, size_t error_size, const char *format, ...)
    __attribute__((format(printf, 3, 4)));
void asteriskd_error_vformat(char *error, size_t error_size, const char *format, va_list arguments)
    __attribute__((format(printf, 3, 0)));
size_t asteriskd_bounded_length(const char *value, size_t capacity);
/* Copies a nonempty string that fits capacity, including its terminator; -1 otherwise. */
int asteriskd_copy_string(char *destination, size_t capacity, const char *source);

/* Matches captured action stdout, so a table listing fits whatever was captured. */
#define ASTERISKD_BYTE_BUFFER_MAX_BYTES (16U * 1024U * 1024U)
struct asteriskd_byte_buffer {
    unsigned char *bytes;
    size_t length;
    size_t capacity;
};
void asteriskd_byte_buffer_destroy(struct asteriskd_byte_buffer *);
int asteriskd_byte_buffer_append(struct asteriskd_byte_buffer *, const void *, size_t);

#endif
