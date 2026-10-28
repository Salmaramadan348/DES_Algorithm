#include "des.h"
#include "key_schedule.h"  

static u32 rotr32(u32 x, int n) { return (x >> n) | (x << (32 - n)); }
static u32 rotl32(u32 x, int n) { return (x << n) | (x >> (32 - n)); }

/* DES round function f(R, K): expansion, key mixing, S-boxes + P. */
static inline u32 feistel(u32 r, const u8 *k)
{
    u32 t = rotr32(r, 1);   /* groups 0..6 come from here */
    u32 u = rotl32(r, 1);   /* group 7 comes from here    */
    return SP[0][((t >> 26) & 0x3F) ^ k[0]]
         | SP[1][((t >> 22) & 0x3F) ^ k[1]]
         | SP[2][((t >> 18) & 0x3F) ^ k[2]]
         | SP[3][((t >> 14) & 0x3F) ^ k[3]]
         | SP[4][((t >> 10) & 0x3F) ^ k[4]]
         | SP[5][((t >>  6) & 0x3F) ^ k[5]]
         | SP[6][((t >>  2) & 0x3F) ^ k[6]]
         | SP[7][( u        & 0x3F) ^ k[7]];
}

/* Encrypt (decrypt=0) or decrypt (decrypt=1) one 64-bit block. */
u64 des_block(u64 x, int decrypt)
{
    u64 ip = 0, out = 0;
    u32 l, r, tmp;
    int i, b;

    for (b = 0; b < 8; b++) ip |= IP_T[b][(x >> (56 - 8 * b)) & 0xFF];

    l = (u32)(ip >> 32);
    r = (u32)ip;

    for (i = 0; i < 16; i++) {
        const u8 *k = decrypt ? subkey[15 - i] : subkey[i];
        tmp = r;
        r = l ^ feistel(r, k);
        l = tmp;
    }

    ip = ((u64)r << 32) | l;   /* final swap (R16 L16) */
    for (b = 0; b < 8; b++) out |= FP_T[b][(ip >> (56 - 8 * b)) & 0xFF];
    return out;
}

/* ECB: transform n bytes (a whole number of 8-byte blocks) in place. */
void crypt_blocks(u8 *b, size_t n, int decrypt)
{
    size_t i;
    for (i = 0; i < n; i += 8) {
        u64 x = ((u64)b[i]     << 56) | ((u64)b[i + 1] << 48) |
                ((u64)b[i + 2] << 40) | ((u64)b[i + 3] << 32) |
                ((u64)b[i + 4] << 24) | ((u64)b[i + 5] << 16) |
                ((u64)b[i + 6] <<  8) |  (u64)b[i + 7];
        x = des_block(x, decrypt);
        b[i]     = (u8)(x >> 56); b[i + 1] = (u8)(x >> 48);
        b[i + 2] = (u8)(x >> 40); b[i + 3] = (u8)(x >> 32);
        b[i + 4] = (u8)(x >> 24); b[i + 5] = (u8)(x >> 16);
        b[i + 6] = (u8)(x >>  8); b[i + 7] = (u8) x;
    }
}