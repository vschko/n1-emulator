/* 20 MHz channels supported by the local two-radio profile.
 * Copyright (c) 2026 Vladislav Shevchenko
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_ARM_N1_CHANNEL_H
#define HW_ARM_N1_CHANNEL_H

#define N1_CHANNELS_2G 13
#define N1_CHANNELS    17

/* The index in the host's completed-channel bitmap is independent of
 * the order in which the firmware chooses to visit these channels. */
static inline unsigned n1_channel_at(unsigned index)
{
    return index < N1_CHANNELS_2G ? index + 1 :
           36 + 4 * (index - N1_CHANNELS_2G);
}

static inline int n1_channel_index(unsigned channel)
{
    if (channel >= 1 && channel <= N1_CHANNELS_2G) {
        return channel - 1;
    }
    if (channel >= 36 && channel <= 48 && !(channel % 4)) {
        return N1_CHANNELS_2G + (channel - 36) / 4;
    }
    return -1;
}

static inline unsigned n1_channel_band(unsigned channel)
{
    return channel > N1_CHANNELS_2G;
}

static inline unsigned n1_channel_mhz(unsigned channel)
{
    return (n1_channel_band(channel) ? 5000 : 2407) + 5 * channel;
}

#endif
