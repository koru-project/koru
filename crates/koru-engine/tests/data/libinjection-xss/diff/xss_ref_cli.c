/*
 * Reference-side half of the koru XSS differential test.
 *
 * Links against the unmodified libinjection sources (libinjection_xss.c and
 * libinjection_html5.c) and prints, for every input, the verdict of
 * libinjection_xss(), the verdict of libinjection_is_xss() for each of the
 * five contexts, and the full HTML5 token stream for each context. The Rust
 * test `tests/xss_differential.rs` produces the same text from the port and
 * compares the two line by line.
 *
 * Modes:
 *   corpus  stdin is a libinjection data file. Lines are read, trimmed,
 *           filtered and URL-decoded exactly as libinjection's src/reader.c
 *           does (the helper functions below are copied from it). The decoded
 *           input is echoed as hex in the first output column.
 *   hex     stdin has one hex-encoded input per line (an empty line is the
 *           empty input). The first output column is "-".
 *
 * Output, one line per input:
 *   <hex|->\t<overall>\t<r0><r1><r2><r3><r4>\t<tokens0>|<tokens1>|...|<tokens4>
 * where each r is 0, 1 or E, and each token stream is a list of
 * "<type>:<start>:<len>," items followed by "=<final result>".
 *
 * Build (never inside the repository):
 *   cc -O2 -I$LIBINJECTION/src -o xss_ref_cli xss_ref_cli.c \
 *      $LIBINJECTION/src/libinjection_xss.c $LIBINJECTION/src/libinjection_html5.c
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libinjection.h"
#include "libinjection_html5.h"
#include "libinjection_xss.h"

/* ---- copied verbatim from libinjection src/reader.c ---- */

static int urlcharmap(char ch) {
    switch (ch) {
    case '0':
        return 0;
    case '1':
        return 1;
    case '2':
        return 2;
    case '3':
        return 3;
    case '4':
        return 4;
    case '5':
        return 5;
    case '6':
        return 6;
    case '7':
        return 7;
    case '8':
        return 8;
    case '9':
        return 9;
    case 'a':
    case 'A':
        return 10;
    case 'b':
    case 'B':
        return 11;
    case 'c':
    case 'C':
        return 12;
    case 'd':
    case 'D':
        return 13;
    case 'e':
    case 'E':
        return 14;
    case 'f':
    case 'F':
        return 15;
    default:
        return 256;
    }
}

static size_t modp_url_decode(char *dest, const char *s, size_t len) {
    const char *deststart = dest;

    size_t i = 0;
    int d = 0;
    while (i < len) {
        switch (s[i]) {
        case '+':
            *dest++ = ' ';
            i += 1;
            break;
        case '%':
            if (i + 2 < len) {
                d = (urlcharmap(s[i + 1]) << 4) | urlcharmap(s[i + 2]);
                if (d < 256) {
                    *dest = (char)d;
                    dest++;
                    i += 3; /* loop will increment one time */
                } else {
                    *dest++ = '%';
                    i += 1;
                }
            } else {
                *dest++ = '%';
                i += 1;
            }
            break;
        default:
            *dest++ = s[i];
            i += 1;
        }
    }
    *dest = '\0';
    return (size_t)(dest - deststart); /* compute "strlen" of dest */
}

static size_t modp_rtrim(char *str, size_t len) {
    while (len) {
        char c = str[len - 1];
        if (c == ' ' || c == '\n' || c == '\t' || c == '\r') {
            str[len - 1] = '\0';
            len -= 1;
        } else {
            break;
        }
    }
    return len;
}

/* ---- end of copied code ---- */

static char result_char(injection_result_t r) {
    if (r == LIBINJECTION_RESULT_FALSE) {
        return '0';
    }
    if (r == LIBINJECTION_RESULT_TRUE) {
        return '1';
    }
    return 'E';
}

static void report(const char *s, size_t len, int echo) {
    static const int flags[5] = {DATA_STATE, VALUE_NO_QUOTE, VALUE_SINGLE_QUOTE,
                                 VALUE_DOUBLE_QUOTE, VALUE_BACK_QUOTE};
    size_t i;
    int f;
    /* exact-size heap copy without terminator, so ASan/valgrind can see
     * any read past the end */
    char *copy = (char *)malloc(len ? len : 1);
    if (copy == NULL) {
        fprintf(stderr, "out of memory\n");
        exit(2);
    }
    memcpy(copy, s, len);

    if (echo) {
        for (i = 0; i < len; ++i) {
            printf("%02x", (unsigned char)copy[i]);
        }
    } else {
        putchar('-');
    }
    printf("\t%c\t", result_char(libinjection_xss(copy, len)));
    for (f = 0; f < 5; ++f) {
        putchar(result_char(libinjection_is_xss(copy, len, flags[f])));
    }
    putchar('\t');
    for (f = 0; f < 5; ++f) {
        h5_state_t hs;
        injection_result_t r;
        if (f > 0) {
            putchar('|');
        }
        libinjection_h5_init(&hs, copy, len, (enum html5_flags)flags[f]);
        while ((r = libinjection_h5_next(&hs)) == LIBINJECTION_RESULT_TRUE) {
            printf("%d:%lu:%lu,", (int)hs.token_type,
                   (unsigned long)(hs.token_start - copy),
                   (unsigned long)hs.token_len);
        }
        printf("=%c", result_char(r));
    }
    putchar('\n');
    free(copy);
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "corpus") == 0) {
        /* same loop as test_positive() in reader.c */
        char linebuf[8192];
        size_t len;
        while (fgets(linebuf, sizeof(linebuf), stdin)) {
            len = modp_rtrim(linebuf, strlen(linebuf));
            if (len == 0) {
                continue;
            }
            if (linebuf[0] == '#') {
                continue;
            }
            len = modp_url_decode(linebuf, linebuf, len);
            report(linebuf, len, 1);
        }
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "hex") == 0) {
        char *line = NULL;
        size_t cap = 0;
        ssize_t n;
        while ((n = getline(&line, &cap, stdin)) >= 0) {
            size_t i, len = 0;
            if (n > 0 && line[n - 1] == '\n') {
                n -= 1;
            }
            if (n % 2 != 0) {
                fprintf(stderr, "odd hex line\n");
                return 2;
            }
            for (i = 0; i + 1 < (size_t)n; i += 2) {
                int hi = hexval(line[i]), lo = hexval(line[i + 1]);
                if (hi < 0 || lo < 0) {
                    fprintf(stderr, "bad hex line\n");
                    return 2;
                }
                line[len++] = (char)((hi << 4) | lo);
            }
            report(line, len, 0);
        }
        free(line);
        return 0;
    }
    fprintf(stderr, "usage: %s corpus|hex < input\n", argv[0]);
    return 2;
}
