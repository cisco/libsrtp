/*
 * aes_icm.h
 *
 * Header for AES Integer Counter Mode.
 *
 * David A. McGrew
 * Cisco Systems, Inc.
 *
 */
/*
 *
 * Copyright (c) 2001-2017, Cisco Systems, Inc.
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
 *   Neither the name of the Cisco Systems, Inc. nor the names of its
 *   contributors may be used to endorse or promote products derived
 *   from this software without specific prior written permission.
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

#ifndef AES_ICM_H
#define AES_ICM_H

#include "cipher.h"
#include "datatypes.h"

/*
 * The last two octets of the counter are the block index, so one keystream
 * segment covers at most 0xffff blocks. Past that the counter carries into
 * the packet index, or wraps, and the keystream repeats, so every backend
 * tracks keystream_len and refuses to run past this limit.
 */
#define SRTP_AES_ICM_MAX_KEYSTREAM_LEN ((size_t)0xffff * 16)

#ifdef OPENSSL

#include <openssl/evp.h>
#include <openssl/aes.h>

typedef struct {
    v128_t counter; /* holds the counter value          */
    v128_t offset;  /* initial offset value             */
    size_t key_size;
    size_t keystream_len;
    EVP_CIPHER_CTX *ctx;
} srtp_aes_icm_ctx_t;

#endif /* OPENSSL */

#ifdef WOLFSSL

#include <wolfssl/wolfcrypt/aes.h>
typedef struct {
    v128_t counter; /* holds the counter value          */
    v128_t offset;  /* initial offset value             */
    uint8_t key[SRTP_AES_256_KEY_LEN];
    size_t key_size;
    size_t keystream_len;
    Aes *ctx;
} srtp_aes_icm_ctx_t;

#endif /* WOLFSSL */

#ifdef MBEDTLS

#include <psa/crypto.h>
typedef struct {
    psa_key_id_t key_id;
    psa_cipher_operation_t op;
} psa_aes_icm_ctx_t;

typedef struct {
    v128_t counter; /* holds the counter value          */
    v128_t offset;  /* initial offset value             */
    size_t nc_off;
    size_t key_size;
    size_t keystream_len;
    psa_aes_icm_ctx_t *ctx;
} srtp_aes_icm_ctx_t;

#endif /* MBEDTLS */

#ifdef NSS

#include <nss.h>
#include <pk11pub.h>

typedef struct {
    v128_t counter;
    v128_t offset;
    size_t key_size;
    size_t keystream_len;
    uint8_t iv[16];
    PK11SymKey *key;
    PK11Context *ctx;
} srtp_aes_icm_ctx_t;

#endif /* NSS */

#endif /* AES_ICM_H */
