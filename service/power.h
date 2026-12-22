// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: GPL-3.0
#ifndef ASTERISKD_SERVICE_POWER_H
#define ASTERISKD_SERVICE_POWER_H
#include <stdbool.h>

struct asteriskd_power_monitor;
struct asteriskd_power_monitor *asteriskd_power_open(void);
void asteriskd_power_close(struct asteriskd_power_monitor *);
bool asteriskd_power_changed(struct asteriskd_power_monitor *);
bool asteriskd_power_dead(const struct asteriskd_power_monitor *);
bool asteriskd_power_idle(struct asteriskd_power_monitor *, bool *);
#endif
