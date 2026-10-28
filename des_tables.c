#include "des_tables.h"
#include "key_schedule.h"  

u64 IP_T[8][256];   /* initial permutation, one table per input byte */
u64 FP_T[8][256];   /* final permutation,   one table per input byte */
u32 SP[8][64];      /* S-box substitution fused with the P permutation */

void init_tables(void)
{
    int b, v, s;


    for (b = 0; b < 8; b++) {
        for (v = 0; v < 256; v++) {
            u64 x = (u64)v << (56 - 8 * b);
            IP_T[b][v] = permute(x, IP, 64, 64);
            FP_T[b][v] = permute(x, FP, 64, 64);
        }
    }

    /* Combined S-box + P table */
    for (s = 0; s < 8; s++) {
        for (v = 0; v < 64; v++) {
            int row = ((v & 0x20) >> 4) | (v & 1);   /* outer bits */
            int col = (v >> 1) & 0xF;                /* inner 4 bits */
            u32 out = (u32)SBOX[s][row * 16 + col] << (28 - 4 * s);
            SP[s][v] = (u32)permute(out, P, 32, 32);
        }
    }
}