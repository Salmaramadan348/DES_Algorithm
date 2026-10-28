#ifndef FILE_UTILS_H
#define FILE_UTILS_H

#include <stdio.h>
#include "des_tables.h"

#define BUF_SIZE (1 << 20)          /* 1 MiB, multiple of 8 */
extern u8 buffer[BUF_SIZE];

/* Reads the key file.  */
int read_key(const char *name, u64 *key);

/* Determines the size of an open binary file. */
int input_size(FILE *f, long *size);

#endif /* FILE_UTILS_H */