// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0

#include "process/process.h"
#include "rules/rules.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

struct output_token {
    const char *bytes;
    size_t length;
};

static bool output_token_equals(const struct output_token *token, const char *text) {
    size_t length = strlen(text);
    return token->length == length && memcmp(token->bytes, text, length) == 0;
}

static bool output_token_decimal(const struct output_token *token) {
    if (token->length == 0U) return false;
    for (size_t index = 0U; index < token->length; ++index) {
        if (token->bytes[index] < '0' || token->bytes[index] > '9') return false;
    }
    return true;
}

static bool output_tokens_equal(
    const struct output_token *tokens, size_t count,
    const char *const *expected, size_t expected_count) {
    if (count != expected_count) return false;
    for (size_t index = 0U; index < count; ++index) {
        if (!output_token_equals(&tokens[index], expected[index])) return false;
    }
    return true;
}

static bool output_token_route_table(
    const struct output_token *token, const char *decimal, uint32_t table) {
    if (output_token_equals(token, decimal)) return true;
    return (table == 255U && output_token_equals(token, "local")) ||
        (table == 254U && output_token_equals(token, "main")) ||
        (table == 253U && output_token_equals(token, "default"));
}

static int output_line_tokens(
    const char *bytes, size_t length, struct output_token *tokens,
    size_t capacity, size_t *count) {
    *count = 0U;
    if (bytes == NULL || length == 0U || tokens == NULL || capacity == 0U ||
        memchr(bytes, '\0', length) != NULL || memchr(bytes, '\n', length) != NULL ||
        memchr(bytes, '\r', length) != NULL) return -1;
    size_t offset = 0U;
    while (offset < length) {
        while (offset < length && (bytes[offset] == ' ' || bytes[offset] == '\t')) ++offset;
        if (offset == length) break;
        size_t start = offset;
        while (offset < length && bytes[offset] != ' ' && bytes[offset] != '\t') {
            unsigned char byte = (unsigned char)bytes[offset];
            if (byte < 0x21U || byte >= 0x7fU) return -1;
            ++offset;
        }
        if (*count == capacity) return -1;
        tokens[*count] = (struct output_token){
            .bytes = bytes + start,
            .length = offset - start,
        };
        ++*count;
    }
    return *count == 0U ? -1 : 0;
}

int asteriskd_ip_rule_output_classify(
    const char *bytes, size_t length, const struct asteriskd_route_effect *effect,
    enum asteriskd_rules_slot_state *state) {
    if (effect == NULL || state == NULL || effect->kind != ASTERISKD_ROUTE_EFFECT_IP_RULE ||
        (effect->family != ASTERISKD_IP_FAMILY_IPV4 &&
         effect->family != ASTERISKD_IP_FAMILY_IPV6) || effect->table == 0U ||
        effect->priority == 0U || effect->mark == 0U || effect->mark_mask == 0U) return -1;
    *state = ASTERISKD_RULES_SLOT_ABSENT;
    if (length == 0U) return 0;
    char priority[24U];
    char mark[32U];
    char table[16U];
    if (snprintf(priority, sizeof(priority), "%" PRIu32 ":", effect->priority) <= 0 ||
        snprintf(mark, sizeof(mark), "0x%08" PRIx32 "/0x%08" PRIx32,
            effect->mark, effect->mark_mask) <= 0 ||
        snprintf(table, sizeof(table), "%" PRIu32, effect->table) <= 0) return -1;
    const char *normal[] = {priority, "from", "all", "fwmark", mark, "lookup", table};
    const char *inverted[] = {
        priority, "not", "from", "all", "fwmark", mark, "lookup", table,
    };
    size_t matches = 0U;
    size_t offset = 0U;
    while (offset < length) {
        const char *line = bytes + offset;
        const char *newline = memchr(line, '\n', length - offset);
        if (newline == NULL) return -1;
        size_t line_length = (size_t)(newline - line);
        if (line_length != 0U && line[line_length - 1U] == '\r') --line_length;
        struct output_token tokens[12U];
        size_t count = 0U;
        if (output_line_tokens(line, line_length, tokens,
                sizeof(tokens) / sizeof(tokens[0]), &count) != 0) return -1;
        if (output_token_equals(&tokens[0], priority)) {
            ++matches;
            bool owned = output_tokens_equal(tokens, count,
                effect->invert_from_all ? inverted : normal,
                effect->invert_from_all ? sizeof(inverted) / sizeof(inverted[0]) :
                    sizeof(normal) / sizeof(normal[0]));
            if (!owned || matches > 1U) {
                *state = ASTERISKD_RULES_SLOT_FOREIGN;
                return 0;
            }
        }
        offset = (size_t)(newline - bytes) + 1U;
    }
    *state = matches == 1U ? ASTERISKD_RULES_SLOT_OWNED : ASTERISKD_RULES_SLOT_ABSENT;
    return 0;
}

static bool route_suffix_valid(
    const struct output_token *tokens, size_t count, size_t offset,
    const char *table_decimal, uint32_t table, bool allow_loopback_source,
    bool require_loopback_source) {
    unsigned seen = 0U;
    while (offset < count) {
        unsigned bit = 0U;
        if (output_token_equals(&tokens[offset], "linkdown") ||
            output_token_equals(&tokens[offset], "onlink")) {
            bit = output_token_equals(&tokens[offset], "linkdown") ? 1U << 0U : 1U << 1U;
            ++offset;
        } else {
            if (offset + 1U >= count) return false;
            if (output_token_equals(&tokens[offset], "proto")) {
                bit = 1U << 2U;
                if (!output_token_equals(&tokens[offset + 1U], "boot") &&
                    !output_token_equals(&tokens[offset + 1U], "static") &&
                    !output_token_equals(&tokens[offset + 1U], "kernel")) return false;
            } else if (output_token_equals(&tokens[offset], "scope")) {
                bit = 1U << 3U;
                if (!output_token_equals(&tokens[offset + 1U], "link") &&
                    !output_token_equals(&tokens[offset + 1U], "host") &&
                    !output_token_equals(&tokens[offset + 1U], "global")) return false;
            } else if (output_token_equals(&tokens[offset], "metric")) {
                bit = 1U << 4U;
                if (!output_token_decimal(&tokens[offset + 1U])) return false;
            } else if (output_token_equals(&tokens[offset], "pref")) {
                bit = 1U << 5U;
                if (!output_token_equals(&tokens[offset + 1U], "low") &&
                    !output_token_equals(&tokens[offset + 1U], "medium") &&
                    !output_token_equals(&tokens[offset + 1U], "high")) return false;
            } else if (output_token_equals(&tokens[offset], "src")) {
                bit = 1U << 7U;
                if (!allow_loopback_source ||
                    !output_token_equals(&tokens[offset + 1U], "127.0.0.1")) return false;
            } else if (output_token_equals(&tokens[offset], "table")) {
                bit = 1U << 6U;
                if (!output_token_route_table(
                        &tokens[offset + 1U], table_decimal, table)) return false;
            } else {
                return false;
            }
            offset += 2U;
        }
        if ((seen & bit) != 0U) return false;
        seen |= bit;
    }
    return !require_loopback_source || (seen & (1U << 7U)) != 0U;
}

int asteriskd_ip_route_output_classify(
    const char *bytes, size_t length, const struct asteriskd_route_effect *effect,
    enum asteriskd_rules_slot_state *state) {
    if (effect == NULL || state == NULL || effect->kind != ASTERISKD_ROUTE_EFFECT_ROUTE ||
        (effect->family != ASTERISKD_IP_FAMILY_IPV4 &&
         effect->family != ASTERISKD_IP_FAMILY_IPV6) || effect->table == 0U ||
        effect->destination[0] == '\0' || effect->interface_name[0] == '\0') return -1;
    *state = ASTERISKD_RULES_SLOT_ABSENT;
    if (length == 0U) return 0;
    char table[16U];
    if (snprintf(table, sizeof(table), "%" PRIu32, effect->table) <= 0) return -1;
    size_t matches = 0U;
    size_t line_offset = 0U;
    while (line_offset < length) {
        const char *line = bytes + line_offset;
        const char *newline = memchr(line, '\n', length - line_offset);
        if (newline == NULL) return -1;
        size_t line_length = (size_t)(newline - line);
        if (line_length != 0U && line[line_length - 1U] == '\r') --line_length;
        struct output_token tokens[20U];
        size_t count = 0U;
        if (output_line_tokens(line, line_length, tokens,
                sizeof(tokens) / sizeof(tokens[0]), &count) != 0) return -1;
        size_t offset = effect->local_route ? 1U : 0U;
        bool destination_matches = count > offset &&
            output_token_equals(&tokens[offset], effect->destination);
        bool table_matches = false;
        bool table_present = false;
        for (size_t index = offset + 1U; index + 1U < count; ++index) {
            if (!output_token_equals(&tokens[index], "table")) continue;
            table_present = true;
            table_matches = output_token_route_table(
                &tokens[index + 1U], table, effect->table);
            break;
        }
        bool only_line = line_offset == 0U && (size_t)(newline - bytes) + 1U == length;
        if (destination_matches && (table_matches || (only_line && !table_present))) {
            ++matches;
            bool owned = !effect->local_route || output_token_equals(&tokens[0], "local");
            owned = owned && count > ++offset && output_token_equals(&tokens[offset], "dev");
            owned = owned && count > ++offset &&
                output_token_equals(&tokens[offset], effect->interface_name);
            ++offset;
            owned = owned && route_suffix_valid(
                tokens, count, offset, table, effect->table,
                effect->family == ASTERISKD_IP_FAMILY_IPV4 && effect->local_route &&
                    effect->table == ASTERISKD_TPROXY_TABLE &&
                    strcmp(effect->destination, "default") == 0 &&
                    strcmp(effect->interface_name, "lo") == 0,
                effect->loopback_source);
            if (!owned || matches > 1U) {
                *state = ASTERISKD_RULES_SLOT_FOREIGN;
                return 0;
            }
        }
        line_offset = (size_t)(newline - bytes) + 1U;
    }
    *state = matches == 1U ? ASTERISKD_RULES_SLOT_OWNED : ASTERISKD_RULES_SLOT_ABSENT;
    return 0;
}

size_t asteriskd_xtables_echo_arguments(const struct asteriskd_config *config,
    enum asteriskd_ip_family family, const char *input, const char **arguments) {
    if (!config || !arguments) return 0U;
    bool ipv6 = family == ASTERISKD_IP_FAMILY_IPV6;
    size_t count = 0U;
    if (!config->enable_fake_icmp) {
        const char *pool = config->fake_dns_ipv4_pool;
        size_t length = strnlen(pool, ASTERISKD_MAX_CIDR);
        if (ipv6 || !config->enable_fake_dns || !length || length >= ASTERISKD_MAX_CIDR ||
            strpbrk(pool, " \t\r\n"))
            return 0U;
        arguments[count++] = "-d";
        arguments[count++] = pool;
    } else if (input) {
        arguments[count++] = "-i";
        arguments[count++] = input;
    }
    arguments[count++] = "-p";
    arguments[count++] = ipv6 ? "ipv6-icmp" : "icmp";
    arguments[count++] = "-m";
    arguments[count++] = ipv6 ? "icmp6" : "icmp";
    arguments[count++] = ipv6 ? "--icmpv6-type" : "--icmp-type";
    arguments[count++] = ipv6 ? "128" : "8";
    arguments[count++] = "-j";
    if (ipv6 && config->enable_ipv6) {
        arguments[count++] = "MARK";
        arguments[count++] = "--set-xmark";
        arguments[count++] = ASTERISKD_ICMP6_MATCH;
    } else {
        arguments[count++] = ipv6 ? "DROP" : "REDIRECT";
    }
    return count;
}

int asteriskd_xtables_cursor_init(struct asteriskd_xtables_cursor *cursor,
    const char *bytes, size_t length, const char *chain) {
    if (!cursor || !bytes || !length || !chain || bytes[length - 1U] != '\n' ||
        memchr(bytes, '\0', length)) return -1;
    size_t size = strnlen(chain, ASTERISKD_MAX_CHAIN_NAME);
    if (!size || size >= ASTERISKD_MAX_CHAIN_NAME) return -1;
    *cursor = (struct asteriskd_xtables_cursor){
        .bytes = bytes, .remaining = length, .chain = chain, .chain_length = size,
    };
    return 0;
}

// One forward scan per chain, including empty chains and interleaved listings.
int asteriskd_xtables_cursor_next(struct asteriskd_xtables_cursor *cursor,
    const char **rule, size_t *length) {
    size_t prefix = 3U + cursor->chain_length;
    while (cursor->remaining) {
        const char *line = cursor->bytes;
        const char *newline = memchr(line, '\n', cursor->remaining);
        if (!newline) return -1;
        size_t size = (size_t)(newline - line);
        cursor->bytes = newline + 1;
        cursor->remaining -= size + 1U;
        if (size && line[size - 1U] == '\r') --size;
        if (!size) return -1;
        if (size < prefix || memcmp(line + 3U, cursor->chain, cursor->chain_length)) continue;
        if (size == prefix && !memcmp(line, "-N ", 3U)) ++cursor->declarations;
        if (memcmp(line, "-A ", 3U) || (size > prefix && line[prefix] != ' ')) continue;
        if (size <= prefix + 1U) return -1;
        ++cursor->rules;
        *rule = line + prefix + 1U;
        *length = size - prefix - 1U;
        return 1;
    }
    cursor->exhausted = true;
    return 0;
}

int asteriskd_xtables_private_chain_counts(
    const char *bytes, size_t length, const char *chain,
    size_t *declaration_count, size_t *rule_count) {
    struct asteriskd_xtables_cursor cursor;
    if (!declaration_count || !rule_count ||
        asteriskd_xtables_cursor_init(&cursor, bytes, length, chain)) return -1;
    const char *rule;
    size_t size;
    int result;
    do {
        result = asteriskd_xtables_cursor_next(&cursor, &rule, &size);
    } while (result > 0);
    *declaration_count = cursor.declarations;
    *rule_count = cursor.rules;
    return result;
}

/*
 * Extracts one table of an iptables-save document in "-S" listing form:
 * builtin chain headers become "-P", user chains "-N", and rules are copied
 * unchanged. Returns 1 when the document has no such table.
 */
int asteriskd_xtables_save_table_listing(
    const char *bytes, size_t length, const char *table,
    struct asteriskd_byte_buffer *listing) {
    if (bytes == NULL || table == NULL || listing == NULL ||
        memchr(bytes, '\0', length) != NULL ||
        (length != 0U && bytes[length - 1U] != '\n')) return -1;
    size_t table_length = strnlen(table, ASTERISKD_MAX_CHAIN_NAME);
    if (table_length == 0U || table_length >= ASTERISKD_MAX_CHAIN_NAME) return -1;
    asteriskd_byte_buffer_destroy(listing);

    bool found = false;
    bool inside = false;
    size_t offset = 0U;
    while (offset < length) {
        const char *line = bytes + offset;
        const char *newline = memchr(line, '\n', length - offset);
        size_t line_length = (size_t)(newline - line);
        offset = (size_t)(newline - bytes) + 1U;
        if (line_length != 0U && line[line_length - 1U] == '\r') --line_length;
        if (line_length == 0U || line[0] == '#') continue;
        if (!inside) {
            if (line[0] == '*' && line_length == table_length + 1U &&
                memcmp(line + 1U, table, table_length) == 0) {
                if (found) goto malformed;
                found = true;
                inside = true;
            }
            continue;
        }
        if (line_length == 6U && memcmp(line, "COMMIT", 6U) == 0) {
            inside = false;
            continue;
        }
        if (line[0] == ':') {
            // ":<chain> <policy> [packets:bytes]"; user chains have policy "-".
            const char *name = line + 1U;
            const char *end = line + line_length;
            const char *space = memchr(name, ' ', (size_t)(end - name));
            if (space == NULL || space == name) goto malformed;
            const char *policy = space + 1U;
            const char *policy_end = memchr(policy, ' ', (size_t)(end - policy));
            if (policy_end == NULL) policy_end = end;
            if (policy_end == policy) goto malformed;
            bool user_chain = policy_end - policy == 1 && policy[0] == '-';
            if (asteriskd_byte_buffer_append(listing, user_chain ? "-N " : "-P ", 3U) != 0 ||
                asteriskd_byte_buffer_append(listing, name, (size_t)(space - name)) != 0 ||
                (!user_chain && (asteriskd_byte_buffer_append(listing, " ", 1U) != 0 ||
                    asteriskd_byte_buffer_append(listing, policy,
                        (size_t)(policy_end - policy)) != 0)) ||
                asteriskd_byte_buffer_append(listing, "\n", 1U) != 0) goto malformed;
            continue;
        }
        if (line_length < 4U || memcmp(line, "-A ", 3U) != 0 ||
            asteriskd_byte_buffer_append(listing, line, line_length) != 0 ||
            asteriskd_byte_buffer_append(listing, "\n", 1U) != 0) goto malformed;
    }
    if (inside) goto malformed;
    return found ? 0 : 1;

malformed:
    asteriskd_byte_buffer_destroy(listing);
    return -1;
}

size_t asteriskd_xtables_hook_match(
    enum asteriskd_hook_match match, bool explicit_module, const char **arguments) {
    if (match == ASTERISKD_HOOK_ANY) return 0U;
    if (match == ASTERISKD_HOOK_ICMP6) {
        arguments[0] = "-p";
        arguments[1] = "ipv6-icmp";
        return 2U;
    }
    if (match != ASTERISKD_HOOK_DNS_TCP && match != ASTERISKD_HOOK_DNS_UDP) return SIZE_MAX;
    const char *protocol = match == ASTERISKD_HOOK_DNS_TCP ? "tcp" : "udp";
    size_t count = 0U;
    arguments[count++] = "-p";
    arguments[count++] = protocol;
    if (explicit_module) {
        arguments[count++] = "-m";
        arguments[count++] = protocol;
    }
    arguments[count++] = "--dport";
    arguments[count++] = "53";
    return count;
}

size_t asteriskd_xtables_hook_arguments(
    const struct asteriskd_traffic_hook *hook, const char **arguments) {
    if (hook == NULL || arguments == NULL) return 0U;
    size_t count = asteriskd_xtables_hook_match(hook->match, true, arguments);
    if (count == SIZE_MAX) return 0U;
    arguments[count++] = "-j";
    if (hook->verdict == ASTERISKD_HOOK_JUMP) {
        arguments[count++] = hook->jump_target;
    } else if (hook->verdict == ASTERISKD_HOOK_DROP) {
        arguments[count++] = "DROP";
    } else if (hook->verdict == ASTERISKD_HOOK_REJECT) {
        arguments[count++] = "REJECT";
        arguments[count++] = "--reject-with";
        arguments[count++] =
            hook->match == ASTERISKD_HOOK_DNS_TCP ? "tcp-reset" : "icmp6-port-unreachable";
    } else {
        return 0U;
    }
    return count;
}

/*
 * iptables releases print the ICMPv6 protocol and match under different
 * names ("icmpv6", "ipv6-icmp", "icmp6"); accept any spelling for either.
 */
static size_t icmpv6_alias_length(const char *text, size_t length) {
    static const char *const aliases[] = {"ipv6-icmp", "icmpv6", "icmp6"};
    for (size_t index = 0U; index < sizeof(aliases) / sizeof(aliases[0]); ++index) {
        size_t size = strlen(aliases[index]);
        if (size <= length && memcmp(text, aliases[index], size) == 0 &&
            (size == length || text[size] == ' '))
            return size;
    }
    return 0U;
}

static bool xtables_rule_matches(const char *rule, size_t length,
    const char *const *arguments, size_t count) {
    for (size_t i = 0U; i < count; ++i) {
        if (i) {
            if (!length || *rule++ != ' ') return false;
            --length;
        }
        const char *token = arguments[i];
        size_t size = token ? strnlen(token, ASTERISKD_MAX_CHILD_ARG) : 0U;
        if (i && size && token[0] == 'i' &&
            (!strcmp(arguments[i - 1U], "-p") || !strcmp(arguments[i - 1U], "-m")) &&
            icmpv6_alias_length(token, size) == size) {
            size_t observed = icmpv6_alias_length(rule, length);
            if (observed == 0U) return false;
            rule += observed;
            length -= observed;
            continue;
        }
        if (!size || size >= ASTERISKD_MAX_CHILD_ARG || size > length ||
            memcmp(rule, token, size) || strpbrk(token, " \t\r\n")) return false;
        rule += size;
        length -= size;
    }
    return !length;
}

bool asteriskd_xtables_cursor_expect(struct asteriskd_xtables_cursor *cursor,
    const char *const *arguments, size_t count) {
    const char *rule;
    size_t length;
    return arguments && asteriskd_xtables_cursor_next(cursor, &rule, &length) == 1 &&
        xtables_rule_matches(rule, length, arguments, count);
}

bool asteriskd_xtables_cursor_complete(struct asteriskd_xtables_cursor *cursor) {
    const char *rule;
    size_t length;
    return asteriskd_xtables_cursor_next(cursor, &rule, &length) == 0 && cursor->declarations == 1U;
}

int asteriskd_xtables_rule_output_locate(
    const char *bytes, size_t length, const char *chain,
    const char *const *arguments, size_t argument_count,
    size_t *matches, size_t *position) {
    struct asteriskd_xtables_cursor cursor;
    if (!matches || !position || (argument_count && !arguments) ||
        asteriskd_xtables_cursor_init(&cursor, bytes, length, chain)) return -1;
    *matches = *position = 0U;
    const char *rule;
    size_t size;
    int result;
    while ((result = asteriskd_xtables_cursor_next(&cursor, &rule, &size)) > 0) {
        if (xtables_rule_matches(rule, size, arguments, argument_count)) {
            ++*matches;
            *position = cursor.rules;
        }
    }
    return result;
}

void asteriskd_rules_runtime_init(struct asteriskd_rules_runtime *runtime) {
    if (runtime == NULL) return;
    memset(runtime, 0, sizeof(*runtime));
    runtime->initialized = true;
}

static bool rules_backend_complete(const struct asteriskd_rules_backend *backend) {
    return backend != NULL && backend->apply_plan != NULL &&
        backend->apply_private != NULL &&
        backend->apply_route != NULL && backend->apply_hook != NULL &&
        backend->probe_private != NULL && backend->probe_route != NULL &&
        backend->probe_hook != NULL && backend->remove_private != NULL &&
        backend->remove_route != NULL && backend->remove_hook != NULL;
}

static bool runtime_has_cleanup(const struct asteriskd_rules_runtime *runtime) {
    for (size_t index = 0U; index < ASTERISKD_RULE_TRANSACTION_MAX_GROUPS; ++index) {
        if (runtime->private_cleanup_required[index] || runtime->hook_cleanup_required[index]) {
            return true;
        }
    }
    for (size_t index = 0U; index < ASTERISKD_RULE_TRANSACTION_MAX_ROUTES; ++index) {
        if (runtime->route_cleanup_required[index]) return true;
    }
    return false;
}

int asteriskd_rules_install(
    struct asteriskd_rules_runtime *runtime,
    const struct asteriskd_config *config,
    const struct asteriskd_rules_backend *backend) {
    if (runtime == NULL || !runtime->initialized || config == NULL || !rules_backend_complete(backend) ||
        runtime->installed || runtime_has_cleanup(runtime)) return ASTERISKD_CONFIG_INVALID;
    struct asteriskd_rule_transaction_plan plan;
    int result = asteriskd_rule_transaction_plan_build(config, &plan);
    if (result != 0) return result;
    runtime->plan = plan;
    if (plan.no_op ||
        (plan.private_group_count == 0U && plan.route_count == 0U &&
         plan.hook_group_count == 0U)) {
        runtime->installed = true;
        ++runtime->generation;
        return 0;
    }
    for (size_t index = 0U; index < plan.private_group_count; ++index) {
        runtime->private_cleanup_required[index] = true;
    }
    for (size_t index = 0U; index < plan.route_count; ++index) {
        runtime->route_cleanup_required[index] = true;
    }
    for (size_t index = 0U; index < plan.hook_group_count; ++index) {
        runtime->hook_cleanup_required[index] = true;
    }
    if (backend->apply_plan(backend->ctx, &runtime->plan) != 0) {
        return ASTERISKD_CONFIG_IO;
    }
    runtime->installed = true;
    ++runtime->generation;
    return 0;
}

static int verify_private(
    const struct asteriskd_rules_runtime *runtime,
    const struct asteriskd_rules_backend *backend) {
    for (size_t index = 0U; index < runtime->plan.private_group_count; ++index) {
        if (!runtime->private_cleanup_required[index]) continue;
        enum asteriskd_rules_slot_state state = ASTERISKD_RULES_SLOT_FOREIGN;
        if (backend->probe_private(backend->ctx, &runtime->plan.private_groups[index], &state) != 0 ||
            state != ASTERISKD_RULES_SLOT_OWNED) return ASTERISKD_CONFIG_IO;
    }
    return 0;
}

static int verify_routes(
    const struct asteriskd_rules_runtime *runtime,
    const struct asteriskd_rules_backend *backend) {
    for (size_t index = 0U; index < runtime->plan.route_count; ++index) {
        if (!runtime->route_cleanup_required[index]) continue;
        enum asteriskd_rules_slot_state state = ASTERISKD_RULES_SLOT_FOREIGN;
        if (backend->probe_route(backend->ctx, &runtime->plan.routes[index], &state) != 0 ||
            state != ASTERISKD_RULES_SLOT_OWNED) return ASTERISKD_CONFIG_IO;
    }
    return 0;
}

static int verify_hooks(
    const struct asteriskd_rules_runtime *runtime,
    const struct asteriskd_rules_backend *backend) {
    for (size_t index = 0U; index < runtime->plan.hook_group_count; ++index) {
        if (!runtime->hook_cleanup_required[index]) continue;
        enum asteriskd_rules_slot_state state = ASTERISKD_RULES_SLOT_FOREIGN;
        if (backend->probe_hook(backend->ctx, &runtime->plan.hook_groups[index], &state) != 0 ||
            state != ASTERISKD_RULES_SLOT_OWNED) return ASTERISKD_CONFIG_IO;
    }
    return 0;
}

int asteriskd_rules_verify(
    struct asteriskd_rules_runtime *runtime,
    const struct asteriskd_rules_backend *backend) {
    if (runtime == NULL || !runtime->initialized || !runtime->installed ||
        !rules_backend_complete(backend)) return ASTERISKD_CONFIG_INVALID;
    if (runtime->plan.no_op) return 0;
    if (verify_private(runtime, backend) != 0 || verify_routes(runtime, backend) != 0 ||
        verify_hooks(runtime, backend) != 0) return ASTERISKD_CONFIG_IO;
    return 0;
}

static int reconcile_private(
    struct asteriskd_rules_runtime *runtime,
    const struct asteriskd_rules_backend *backend) {
    for (size_t index = 0U; index < runtime->plan.private_group_count; ++index) {
        if (!runtime->private_cleanup_required[index]) continue;
        enum asteriskd_rules_slot_state state = ASTERISKD_RULES_SLOT_FOREIGN;
        if (backend->probe_private(backend->ctx, &runtime->plan.private_groups[index], &state) != 0 ||
            state == ASTERISKD_RULES_SLOT_FOREIGN) return ASTERISKD_CONFIG_IO;
        if (state == ASTERISKD_RULES_SLOT_ABSENT &&
            backend->apply_private(backend->ctx, &runtime->plan.private_groups[index]) != 0) {
            return ASTERISKD_CONFIG_IO;
        }
    }
    return 0;
}

static int reconcile_routes(
    struct asteriskd_rules_runtime *runtime,
    const struct asteriskd_rules_backend *backend) {
    for (size_t index = 0U; index < runtime->plan.route_count; ++index) {
        if (!runtime->route_cleanup_required[index]) continue;
        enum asteriskd_rules_slot_state state = ASTERISKD_RULES_SLOT_FOREIGN;
        if (backend->probe_route(backend->ctx, &runtime->plan.routes[index], &state) != 0 ||
            state == ASTERISKD_RULES_SLOT_FOREIGN) return ASTERISKD_CONFIG_IO;
        if (state == ASTERISKD_RULES_SLOT_ABSENT &&
            backend->apply_route(backend->ctx, &runtime->plan.routes[index]) != 0) {
            return ASTERISKD_CONFIG_IO;
        }
    }
    return 0;
}

static int reconcile_hooks(
    struct asteriskd_rules_runtime *runtime,
    const struct asteriskd_rules_backend *backend) {
    for (size_t index = 0U; index < runtime->plan.hook_group_count; ++index) {
        if (!runtime->hook_cleanup_required[index]) continue;
        enum asteriskd_rules_slot_state state = ASTERISKD_RULES_SLOT_FOREIGN;
        if (backend->probe_hook(backend->ctx, &runtime->plan.hook_groups[index], &state) != 0 ||
            state == ASTERISKD_RULES_SLOT_FOREIGN) return ASTERISKD_CONFIG_IO;
        if (state == ASTERISKD_RULES_SLOT_ABSENT &&
            backend->apply_hook(backend->ctx, &runtime->plan.hook_groups[index]) != 0) {
            return ASTERISKD_CONFIG_IO;
        }
    }
    return 0;
}

int asteriskd_rules_reconcile(
    struct asteriskd_rules_runtime *runtime,
    const struct asteriskd_rules_backend *backend) {
    if (runtime == NULL || !runtime->initialized || !runtime->installed ||
        !rules_backend_complete(backend)) return ASTERISKD_CONFIG_INVALID;
    if (!runtime->plan.no_op && (reconcile_private(runtime, backend) != 0 ||
            reconcile_routes(runtime, backend) != 0 || reconcile_hooks(runtime, backend) != 0)) {
        return ASTERISKD_CONFIG_IO;
    }
    ++runtime->generation;
    return 0;
}

int asteriskd_rules_remove(
    struct asteriskd_rules_runtime *runtime,
    const struct asteriskd_rules_backend *backend) {
    if (runtime == NULL || !runtime->initialized || !rules_backend_complete(backend)) {
        return ASTERISKD_CONFIG_INVALID;
    }
    int result = 0;
    for (size_t count = runtime->plan.hook_group_count; count > 0U; --count) {
        size_t index = count - 1U;
        if (!runtime->hook_cleanup_required[index]) continue;
        if (backend->remove_hook(backend->ctx, &runtime->plan.hook_groups[index]) == 0) {
            runtime->hook_cleanup_required[index] = false;
        } else {
            result = ASTERISKD_CONFIG_IO;
        }
    }
    for (size_t count = runtime->plan.route_count; count > 0U; --count) {
        size_t index = count - 1U;
        if (!runtime->route_cleanup_required[index]) continue;
        if (backend->remove_route(backend->ctx, &runtime->plan.routes[index]) == 0) {
            runtime->route_cleanup_required[index] = false;
        } else {
            result = ASTERISKD_CONFIG_IO;
        }
    }
    for (size_t count = runtime->plan.private_group_count; count > 0U; --count) {
        size_t index = count - 1U;
        if (!runtime->private_cleanup_required[index]) continue;
        if (backend->remove_private(backend->ctx, &runtime->plan.private_groups[index]) == 0) {
            runtime->private_cleanup_required[index] = false;
        } else {
            result = ASTERISKD_CONFIG_IO;
        }
    }
    if (!runtime_has_cleanup(runtime)) runtime->installed = false;
    return result;
}
