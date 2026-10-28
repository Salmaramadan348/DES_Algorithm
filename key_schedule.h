#ifndef KEY_SCHEDULE_H
#define KEY_SCHEDULE_H

#include "des_tables.h"

/* 16 round keys, each as eight 6-bit groups (defined in key_schedule.c) */
extern u8 subkey[16][8];

/* Generic bit permutation (used by init_tables and key_schedule) */
u64 permute(u64 in, const u8 *table, int n_out, int n_in);

/* Build the 16 round keys from the 64-bit key. */
void key_schedule(u64 key);

#endif 