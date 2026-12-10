/*
 * test_util.c
 *
 * Unit tests for the test app utilities
 *
 */
/*
 *
 * Copyright (c) 2026
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *   Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 *
 *   Redistributions in binary form must reproduce the above
 *   copyright notice, this list of conditions and the following
 *   disclaimer in the documentation and/or other materials provided
 *   with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED
 * OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */

#include "acutest.h"

#include "util.h"

#include <stdlib.h>
#include <string.h>

/* 40 base64 characters, the length rtpw derives for a 30 octet key and salt */
static const char full_key_b64[] = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwd";

static void base64_decode_full_length_key(void)
{
    uint8_t out[96];
    uint8_t expected[30];
    int pad = -1;

    for (size_t i = 0; i < sizeof(expected); i++) {
        expected[i] = (uint8_t)i;
    }

    memset(out, 0, sizeof(out));
    TEST_CHECK(base64_string_to_octet_string(out, &pad, full_key_b64, 40) ==
               40);
    TEST_CHECK(pad == 0);
    TEST_CHECK(memcmp(out, expected, sizeof(expected)) == 0);
}

/*
 * rtpw passes the length it expects for the configured profile rather than the
 * length of the argument, so a shorter -b value used to be decoded past the
 * end of the string.
 */
static void base64_decode_rejects_short_string(void)
{
    const char *arg = "AAAA";
    char *in = malloc(strlen(arg) + 1);
    uint8_t out[96];
    uint8_t untouched[96];
    int pad = -1;

    TEST_ASSERT(in != NULL);
    memcpy(in, arg, strlen(arg) + 1);

    memset(out, 0, sizeof(out));
    memset(untouched, 0, sizeof(untouched));
    TEST_CHECK(base64_string_to_octet_string(out, &pad, in, 40) == 0);
    TEST_CHECK(pad == 0);
    TEST_CHECK(memcmp(out, untouched, sizeof(out)) == 0);

    free(in);
}

static void base64_decode_rejects_unaligned_length(void)
{
    uint8_t out[96];
    int pad = -1;

    memset(out, 0, sizeof(out));
    TEST_CHECK(base64_string_to_octet_string(out, &pad, full_key_b64, 39) == 0);
    TEST_CHECK(pad == 0);
}

TEST_LIST = { { "base64_decode_full_length_key()",
                base64_decode_full_length_key },
              { "base64_decode_rejects_short_string()",
                base64_decode_rejects_short_string },
              { "base64_decode_rejects_unaligned_length()",
                base64_decode_rejects_unaligned_length },
              { 0 } };
