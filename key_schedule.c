#include "key_schedule.h"

u8 subkey[16][8];  /* 16 round keys, each as eight 6-bit groups */
u64 permute(u64 in, const u8 *table, int n_out, int n_in)
{
    u64 out = 0;
    int i;
    for (i = 0; i < n_out; i++)
        out = (out << 1) | ((in >> (n_in - table[i])) & 1ULL);
    return out;
}

/* Build the 16 round keys from the 64-bit key. */
void key_schedule(u64 key)
{
    u64 cd = permute(key, PC1, 56, 64);
    u32 c = (u32)(cd >> 28) & 0x0FFFFFFF;
    u32 d = (u32)cd & 0x0FFFFFFF;
    int r, i;

    for (r = 0; r < 16; r++) {
        for (i = 0; i < SHIFTS[r]; i++) {            /* 28-bit rotate left */
            c = ((c << 1) | (c >> 27)) & 0x0FFFFFFF;
            d = ((d << 1) | (d >> 27)) & 0x0FFFFFFF;
        }
        u64 k = permute(((u64)c << 28) | d, PC2, 48, 56);
        for (i = 0; i < 8; i++)
            subkey[r][i] = (u8)((k >> (42 - 6 * i)) & 0x3F);
    }
}