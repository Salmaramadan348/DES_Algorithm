#include "file_utils.h"

u8 buffer[BUF_SIZE];

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int read_key(const char *name, u64 *key)
{
    u8 buf[64];
    size_t n, i;
    FILE *f = fopen(name, "rb");
    if (!f) return 0;
    n = fread(buf, 1, sizeof buf, f);
    fclose(f);

    if (n == 8) {
        u64 k = 0;
        for (i = 0; i < 8; i++) k = (k << 8) | buf[i];
        *key = k;
        return 1;
    }
    if (n >= 16) {
        u64 k = 0;
        for (i = 0; i < 16; i++) {
            int h = hexval(buf[i]);
            if (h < 0) return 0;
            k = (k << 4) | (u64)h;
        }
        *key = k;
        return 1;
    }
    return 0;
}

int input_size(FILE *f, long *size)
{
    long s;
    if (fseek(f, 0L, SEEK_END) != 0) return 0;
    s = ftell(f);
    if (fseek(f, 0L, SEEK_SET) != 0) return -1;
    if (s < 0) return 0;
    *size = s;
    return 1;
}