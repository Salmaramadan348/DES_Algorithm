#include <stdio.h>
#include "des_tables.h"
#include "key_schedule.h"
#include "des.h"
#include "file_utils.h"
/*

 */

int main(int argc, char **argv)
{
    int decrypt, st;
    u64 key;
    long size = 0;
    FILE *in, *out;
    size_t n;

    if (argc != 5 || !((argv[1][0] == 'e' || argv[1][0] == 'd') && !argv[1][1])) {
        fprintf(stderr, "Usage: %s \"e\"|\"d\" key input output\n", argv[0]);
        return 1;
    }
    decrypt = (argv[1][0] == 'd');

    if (!read_key(argv[2], &key)) {
        fprintf(stderr, "Error: cannot read a valid key from %s\n", argv[2]);
        return 1;
    }

    in = fopen(argv[3], "rb");
    if (!in) { fprintf(stderr, "Error: cannot open %s\n", argv[3]); return 1; }

    /* Reject an invalid length BEFORE creating the output file. */
    st = input_size(in, &size);
    if (st < 0) {
        fprintf(stderr, "Error: cannot read %s\n", argv[3]);
        fclose(in);
        return 1;
    }
    if (st == 1 && size % 8 != 0) {
        fprintf(stderr, "Error: %s is %ld bytes; the length must be a multiple of 8 "
                        "(no padding is used)\n", argv[3], size);
        fclose(in);
        return 1;
    }

    out = fopen(argv[4], "wb");
    if (!out) {
        fprintf(stderr, "Error: cannot create %s\n", argv[4]);
        fclose(in);
        return 1;
    }

    init_tables();
    key_schedule(key);

    while ((n = fread(buffer, 1, BUF_SIZE, in)) > 0) {
        if (n & 7) {
            fprintf(stderr, "Error: %s ends with an incomplete block (%u extra byte(s)); "
                            "the length must be a multiple of 8\n",
                    argv[3], (unsigned)(n & 7));
            fclose(in); fclose(out);
            return 1;
        }
        crypt_blocks(buffer, n, decrypt);
        if (fwrite(buffer, 1, n, out) != n) {
            fprintf(stderr, "Error: write failed\n");
            fclose(in); fclose(out);
            return 1;
        }
    }
    if (ferror(in)) {
        fprintf(stderr, "Error: read failed on %s\n", argv[3]);
        fclose(in); fclose(out);
        return 1;
    }

    fclose(in);
    if (fclose(out) != 0) {
        fprintf(stderr, "Error: write failed\n");
        return 1;
    }
    return 0;
}