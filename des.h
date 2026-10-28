#ifndef DES_H
#define DES_H

#include <stddef.h>
#include "des_tables.h"

/* Encrypt (decrypt=0) or decrypt (decrypt=1) one 64-bit block. */
u64 des_block(u64 x, int decrypt);

/* ECB: transform n bytes (a whole number of 8-byte blocks) in place. */
void crypt_blocks(u8 *b, size_t n, int decrypt);

#endif /* DES_H */