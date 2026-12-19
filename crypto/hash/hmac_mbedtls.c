/*
 * hmac_mbedtls.c
 *
 * Implementation of hmac srtp_auth_type_t that leverages Mbedtls
 *
 * YongCheng Yang
 */
/*
 *
 * Copyright(c) 2013-2017, Cisco Systems, Inc.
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

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include "auth.h"
#include "alloc.h"
#include "err.h" /* for srtp_debug */
#include "auth_test_cases.h"
/* build_info.h was added in mbedtls 3.0; mbedtls 2.x ships version.h only.
 * Use __has_include so the gate still resolves on 2.x (the legacy code path).
 */
#if defined(__has_include) && __has_include(<mbedtls/build_info.h>)
#include <mbedtls/build_info.h>
#else
#include <mbedtls/version.h>
#endif
#if MBEDTLS_VERSION_MAJOR >= 4
#include <psa/crypto.h>
#include <string.h>

/*
 * HMAC-SHA1 (RFC 2104): the SHA-1 states after K ^ ipad and K ^ opad are
 * hashed once per key and cloned per packet. Each auth context keeps both
 * for its life, which assumes the PSA driver can hold many hash operations.
 * A PSA implementation that can not clone a hash operation gets a PSA MAC
 * set up per packet instead.
 */
#define SRTP_HMAC_SHA1_BLOCK_SIZE 64 /* SHA-1 input block, bytes */
#define SRTP_HMAC_IPAD 0x36          /* RFC 2104 inner pad byte */
#define SRTP_HMAC_OPAD 0x5c          /* RFC 2104 outer pad byte */

typedef struct {
    psa_hash_operation_t inner_base;
    psa_hash_operation_t outer_base;
    psa_hash_operation_t work; /* per packet: inner hash, then outer */
    psa_mac_operation_t mac;   /* per packet, without psa_hash_clone() */
    psa_key_id_t key_id;       /* the MAC key; PSA_KEY_ID_NULL with clone */
    int work_started;          /* this packet's hash or MAC is set up */
} psa_hmac_ctx_t;

/* A PSA MAC per packet, as the PSA implementation can not clone a hash */
static int srtp_hmac_psa_uses_mac(const psa_hmac_ctx_t *state)
{
    return state->key_id != PSA_KEY_ID_NULL;
}

static void srtp_hmac_psa_abort_work(psa_hmac_ctx_t *state)
{
    psa_hash_abort(&state->work);
    psa_mac_abort(&state->mac);
    state->work_started = 0;
}

static void srtp_hmac_psa_abort_all(psa_hmac_ctx_t *state)
{
    srtp_hmac_psa_abort_work(state);
    psa_hash_abort(&state->inner_base);
    psa_hash_abort(&state->outer_base);
    if (srtp_hmac_psa_uses_mac(state)) {
        psa_destroy_key(state->key_id);
        state->key_id = PSA_KEY_ID_NULL;
    }
}

/* Start this packet's inner hash from inner_base, or its MAC */
static srtp_err_status_t srtp_hmac_psa_begin(psa_hmac_ctx_t *state)
{
    psa_status_t status;

    srtp_hmac_psa_abort_work(state); /* idempotent, safe on first use */
    state->work = psa_hash_operation_init();
    state->mac = psa_mac_operation_init();
    if (srtp_hmac_psa_uses_mac(state)) {
        status = psa_mac_sign_setup(&state->mac, state->key_id,
                                    PSA_ALG_HMAC(PSA_ALG_SHA_1));
    } else {
        status = psa_hash_clone(&state->inner_base, &state->work);
    }
    if (status != PSA_SUCCESS) {
        srtp_hmac_psa_abort_work(state);
        return srtp_err_status_auth_fail;
    }
    state->work_started = 1;
    return srtp_err_status_ok;
}

/* Start this packet's hash or MAC, unless start() did */
static srtp_err_status_t srtp_hmac_psa_ensure_begun(psa_hmac_ctx_t *state)
{
    return state->work_started ? srtp_err_status_ok
                               : srtp_hmac_psa_begin(state);
}

/* Add message bytes to this packet's hash or MAC */
static psa_status_t srtp_hmac_psa_update_work(psa_hmac_ctx_t *state,
                                              const uint8_t *message,
                                              size_t len)
{
    if (srtp_hmac_psa_uses_mac(state)) {
        return psa_mac_update(&state->mac, message, len);
    }
    return psa_hash_update(&state->work, message, len);
}

/* Start `op` as SHA-1 over one block of (key_block ^ pad_byte) */
static psa_status_t srtp_hmac_psa_hash_pad(
    psa_hash_operation_t *op,
    const uint8_t key_block[SRTP_HMAC_SHA1_BLOCK_SIZE],
    uint8_t pad_byte)
{
    uint8_t padded[SRTP_HMAC_SHA1_BLOCK_SIZE];
    psa_status_t status;
    int i;

    for (i = 0; i < SRTP_HMAC_SHA1_BLOCK_SIZE; i++) {
        padded[i] = key_block[i] ^ pad_byte;
    }
    status = psa_hash_setup(op, PSA_ALG_SHA_1);
    if (status == PSA_SUCCESS) {
        status = psa_hash_update(op, padded, sizeof(padded));
    }
    octet_string_set_to_zero(padded, sizeof(padded));
    return status;
}

#else
#include <mbedtls/md.h>
#endif

#define SHA1_DIGEST_SIZE 20

/* the debug module for authentiation */

srtp_debug_module_t srtp_mod_hmac = {
    0,                   /* debugging is off by default */
    "hmac sha-1 mbedtls" /* printable name for module   */
};

#if MBEDTLS_VERSION_MAJOR >= 4
/*
 * Set up the context for a PSA MAC per packet, with K as a PSA HMAC key. For
 * a PSA implementation that can not prepare the pad states: no plain SHA-1,
 * or no psa_hash_clone() (a driver without one may answer
 * PSA_ERROR_NOT_SUPPORTED or PSA_ERROR_BAD_STATE).
 */
static srtp_err_status_t srtp_hmac_psa_init_mac(psa_hmac_ctx_t *state,
                                                const uint8_t *key,
                                                int key_len)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t status;

    srtp_hmac_psa_abort_all(state);
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    /* SIGN_HASH for PSA 1.0 implementations, SIGN_MESSAGE for 1.1 and later */
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH |
                                       PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_1));
    status = psa_import_key(&attr, key, (size_t)key_len, &state->key_id);
    if (status != PSA_SUCCESS) {
        debug_print(srtp_mod_hmac, "psa_import_key failed: %d", (int)status);
        return srtp_err_status_auth_fail;
    }
    /* this packet's MAC starts in start() or the first update()/compute() */
    return srtp_err_status_ok;
}
#endif

static srtp_err_status_t srtp_hmac_mbedtls_alloc(srtp_auth_t **a,
                                                 int key_len,
                                                 int out_len)
{
    extern const srtp_auth_type_t srtp_hmac;

    debug_print(srtp_mod_hmac, "allocating auth func with key length %d",
                key_len);
    debug_print(srtp_mod_hmac, "                          tag length %d",
                out_len);

    /* check output length - should be less than 20 bytes */
    if (out_len > SHA1_DIGEST_SIZE) {
        return srtp_err_status_bad_param;
    }

    *a = (srtp_auth_t *)srtp_crypto_alloc(sizeof(srtp_auth_t));
    if (*a == NULL) {
        return srtp_err_status_alloc_fail;
    }
#if MBEDTLS_VERSION_MAJOR >= 4
    {
        psa_hmac_ctx_t *state;
        psa_status_t status = psa_crypto_init();
        if (status != PSA_SUCCESS) {
            debug_print(srtp_mod_hmac, "psa_crypto_init failed: %d", status);
            srtp_crypto_free(*a);
            *a = NULL;
            return srtp_err_status_init_fail;
        }
        state = (psa_hmac_ctx_t *)srtp_crypto_alloc(sizeof(psa_hmac_ctx_t));
        if (state == NULL) {
            srtp_crypto_free(*a);
            *a = NULL;
            return srtp_err_status_alloc_fail;
        }
        state->inner_base = psa_hash_operation_init();
        state->outer_base = psa_hash_operation_init();
        state->work = psa_hash_operation_init();
        state->mac = psa_mac_operation_init();
        state->key_id = PSA_KEY_ID_NULL;
        state->work_started = 0;
        (*a)->state = state;
    }
#else
    // allocate the buffer of mbedtls context.
    (*a)->state = srtp_crypto_alloc(sizeof(mbedtls_md_context_t));
    if ((*a)->state == NULL) {
        srtp_crypto_free(*a);
        *a = NULL;
        return srtp_err_status_alloc_fail;
    }
    mbedtls_md_init((mbedtls_md_context_t *)(*a)->state);
#endif

    /* set pointers */
    (*a)->type = &srtp_hmac;
    (*a)->out_len = out_len;
    (*a)->key_len = key_len;
    (*a)->prefix_len = 0;

    return srtp_err_status_ok;
}

static srtp_err_status_t srtp_hmac_mbedtls_dealloc(srtp_auth_t *a)
{
#if MBEDTLS_VERSION_MAJOR >= 4
    psa_hmac_ctx_t *hmac_ctx = (psa_hmac_ctx_t *)a->state;
    if (hmac_ctx) {
        srtp_hmac_psa_abort_all(hmac_ctx);
        /* the base states are derived from the key */
        octet_string_set_to_zero(hmac_ctx, sizeof(psa_hmac_ctx_t));
        srtp_crypto_free(hmac_ctx);
    }
#else
    mbedtls_md_context_t *hmac_ctx;
    hmac_ctx = (mbedtls_md_context_t *)a->state;
    mbedtls_md_free(hmac_ctx);
    srtp_crypto_free(hmac_ctx);
#endif
    /* zeroize entire state*/
    octet_string_set_to_zero(a, sizeof(srtp_auth_t));

    /* free memory */
    srtp_crypto_free(a);

    return srtp_err_status_ok;
}

static srtp_err_status_t srtp_hmac_mbedtls_start(void *statev)
{
#if MBEDTLS_VERSION_MAJOR >= 4
    return srtp_hmac_psa_begin((psa_hmac_ctx_t *)statev);
#else
    mbedtls_md_context_t *state = (mbedtls_md_context_t *)statev;
    if (mbedtls_md_hmac_reset(state) != 0)
        return srtp_err_status_auth_fail;

    return srtp_err_status_ok;
#endif
}

static srtp_err_status_t srtp_hmac_mbedtls_init(void *statev,
                                                const uint8_t *key,
                                                int key_len)
{
#if MBEDTLS_VERSION_MAJOR >= 4
    psa_hmac_ctx_t *state = (psa_hmac_ctx_t *)statev;
    uint8_t key_block[SRTP_HMAC_SHA1_BLOCK_SIZE];
    size_t key_size = 0;
    psa_status_t status = PSA_SUCCESS;

    if (key_len < 0) {
        return srtp_err_status_bad_param;
    }
    if (key_len == 0) {
        return srtp_err_status_auth_fail; /* as the PSA HMAC key import did */
    }

    srtp_hmac_psa_abort_all(state);
    state->inner_base = psa_hash_operation_init();
    state->outer_base = psa_hash_operation_init();
    state->work = psa_hash_operation_init();

    /* K: hashed if longer than a block, then zero-padded. The digest has
     * its own buffer, as PSA may write all of the output buffer. */
    memset(key_block, 0, sizeof(key_block));
    if (key_len > SRTP_HMAC_SHA1_BLOCK_SIZE) {
        uint8_t digest[SHA1_DIGEST_SIZE];

        status = psa_hash_compute(PSA_ALG_SHA_1, key, (size_t)key_len, digest,
                                  sizeof(digest), &key_size);
        if (status != PSA_SUCCESS || key_size != sizeof(digest)) {
            octet_string_set_to_zero(digest, sizeof(digest));
            return srtp_hmac_psa_init_mac(state, key, key_len);
        }
        memcpy(key_block, digest, sizeof(digest));
        octet_string_set_to_zero(digest, sizeof(digest));
    } else if (key_len > 0) {
        memcpy(key_block, key, (size_t)key_len);
    }

    status =
        srtp_hmac_psa_hash_pad(&state->inner_base, key_block, SRTP_HMAC_IPAD);
    if (status == PSA_SUCCESS) {
        status = srtp_hmac_psa_hash_pad(&state->outer_base, key_block,
                                        SRTP_HMAC_OPAD);
    }
    octet_string_set_to_zero(key_block, sizeof(key_block));
    if (status != PSA_SUCCESS) {
        return srtp_hmac_psa_init_mac(state, key, key_len);
    }

    /* Start the first packet's inner hash; this also finds out whether the
     * PSA implementation can clone a hash operation */
    if (psa_hash_clone(&state->inner_base, &state->work) != PSA_SUCCESS) {
        return srtp_hmac_psa_init_mac(state, key, key_len);
    }
    state->work_started = 1;
    return srtp_err_status_ok;
#else
    mbedtls_md_context_t *state = (mbedtls_md_context_t *)statev;
    const mbedtls_md_info_t *info = NULL;

    info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    if (info == NULL)
        return srtp_err_status_auth_fail;

    if (mbedtls_md_setup(state, info, 1) != 0)
        return srtp_err_status_auth_fail;

    debug_print(srtp_mod_hmac, "mbedtls setup, name: %s",
                mbedtls_md_get_name(info));
    debug_print(srtp_mod_hmac, "mbedtls setup, size: %d",
                mbedtls_md_get_size(info));

    if (mbedtls_md_hmac_starts(state, key, key_len) != 0)
        return srtp_err_status_auth_fail;

    return srtp_err_status_ok;
#endif
}

static srtp_err_status_t srtp_hmac_mbedtls_update(void *statev,
                                                  const uint8_t *message,
                                                  int msg_octets)
{
#if MBEDTLS_VERSION_MAJOR >= 4
    psa_hmac_ctx_t *state = (psa_hmac_ctx_t *)statev;

    if (msg_octets < 0) {
        return srtp_err_status_bad_param;
    }

    debug_print(srtp_mod_hmac, "input: %s",
                srtp_octet_string_hex_string(message, msg_octets));

    if (srtp_hmac_psa_ensure_begun(state) != srtp_err_status_ok) {
        return srtp_err_status_auth_fail;
    }
    if (srtp_hmac_psa_update_work(state, message, (size_t)msg_octets) !=
        PSA_SUCCESS) {
        srtp_hmac_psa_abort_work(state);
        return srtp_err_status_auth_fail;
    }
    return srtp_err_status_ok;
#else
    mbedtls_md_context_t *state = (mbedtls_md_context_t *)statev;

    debug_print(srtp_mod_hmac, "input: %s",
                srtp_octet_string_hex_string(message, msg_octets));

    if (mbedtls_md_hmac_update(state, message, msg_octets) != 0)
        return srtp_err_status_auth_fail;

    return srtp_err_status_ok;
#endif
}

#if MBEDTLS_VERSION_MAJOR >= 4
/* psa_mac_sign_finish() into a SHA-1 digest, which it must fill */
static psa_status_t srtp_hmac_psa_mac_finish(psa_mac_operation_t *op,
                                             uint8_t tag[SHA1_DIGEST_SIZE])
{
    size_t len = 0;
    psa_status_t status = psa_mac_sign_finish(op, tag, SHA1_DIGEST_SIZE, &len);

    if (status == PSA_SUCCESS && len != SHA1_DIGEST_SIZE) {
        return PSA_ERROR_GENERIC_ERROR;
    }
    return status;
}

/* psa_hash_finish() into a SHA-1 digest, which it must fill */
static psa_status_t srtp_hmac_psa_hash_finish(psa_hash_operation_t *op,
                                              uint8_t out[SHA1_DIGEST_SIZE])
{
    size_t len = 0;
    psa_status_t status = psa_hash_finish(op, out, SHA1_DIGEST_SIZE, &len);

    if (status == PSA_SUCCESS && len != SHA1_DIGEST_SIZE) {
        return PSA_ERROR_GENERIC_ERROR;
    }
    return status;
}

/* This packet's tag: from the MAC, or SHA-1((K ^ opad) || inner hash) */
static psa_status_t srtp_hmac_psa_finish(psa_hmac_ctx_t *state,
                                         uint8_t tag[SHA1_DIGEST_SIZE])
{
    uint8_t inner[SHA1_DIGEST_SIZE];
    psa_status_t status;

    if (srtp_hmac_psa_uses_mac(state)) {
        return srtp_hmac_psa_mac_finish(&state->mac, tag);
    }

    status = srtp_hmac_psa_hash_finish(&state->work, inner);
    if (status != PSA_SUCCESS) {
        goto end;
    }
    /* the outer hash in work: finish left it free */
    status = psa_hash_clone(&state->outer_base, &state->work);
    if (status != PSA_SUCCESS) {
        goto end;
    }
    status = psa_hash_update(&state->work, inner, sizeof(inner));
    if (status != PSA_SUCCESS) {
        goto end;
    }
    status = srtp_hmac_psa_hash_finish(&state->work, tag);

end:
    octet_string_set_to_zero(inner, sizeof(inner));
    return status;
}
#endif

static srtp_err_status_t srtp_hmac_mbedtls_compute(void *statev,
                                                   const uint8_t *message,
                                                   int msg_octets,
                                                   int tag_len,
                                                   uint8_t *result)
{
    uint8_t hash_value[SHA1_DIGEST_SIZE];
    int i;

    /* check tag length, return error if we can't provide the value expected */
    if (tag_len > SHA1_DIGEST_SIZE) {
        return srtp_err_status_bad_param;
    }

#if MBEDTLS_VERSION_MAJOR >= 4
    {
        psa_hmac_ctx_t *state = (psa_hmac_ctx_t *)statev;
        psa_status_t status;

        if (msg_octets < 0) {
            return srtp_err_status_bad_param;
        }

        if (srtp_hmac_psa_ensure_begun(state) != srtp_err_status_ok) {
            return srtp_err_status_auth_fail;
        }
        state->work_started = 0; /* consumed below */

        status = srtp_hmac_psa_update_work(state, message, (size_t)msg_octets);
        if (status != PSA_SUCCESS) {
            srtp_hmac_psa_abort_work(state);
            return srtp_err_status_auth_fail;
        }
        status = srtp_hmac_psa_finish(state, hash_value);
        if (status != PSA_SUCCESS) {
            srtp_hmac_psa_abort_work(state);
            return srtp_err_status_auth_fail;
        }
    }
#else
    {
        mbedtls_md_context_t *state = (mbedtls_md_context_t *)statev;
        /* hash message, copy output into H */
        if (mbedtls_md_hmac_update(statev, message, msg_octets) != 0)
            return srtp_err_status_auth_fail;

        if (mbedtls_md_hmac_finish(state, hash_value) != 0)
            return srtp_err_status_auth_fail;
    }
#endif

    /* copy hash_value to *result */
    for (i = 0; i < tag_len; i++) {
        result[i] = hash_value[i];
    }

    debug_print(srtp_mod_hmac, "output: %s",
                srtp_octet_string_hex_string(hash_value, tag_len));

    return srtp_err_status_ok;
}

/* end test case 0 */

static const char srtp_hmac_mbedtls_description[] =
    "hmac sha-1 authentication function using mbedtls";

/* RFC 2202 test case 6: a key longer than a block (hmac.c takes at most 20) */
#define SRTP_HMAC_RFC2202_LONG_KEY_LEN 80
/* clang-format off */
static const uint8_t srtp_hmac_long_key_case_key[SRTP_HMAC_RFC2202_LONG_KEY_LEN] = {
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa
};
static const uint8_t srtp_hmac_long_key_case_data[] =
    "Test Using Larger Than Block-Size Key - Hash Key First";
static const uint8_t srtp_hmac_long_key_case_tag[SHA1_DIGEST_SIZE] = {
    0xaa, 0x4a, 0xe5, 0xe1, 0x52, 0x72, 0xd0, 0x0e, 0x95, 0x70,
    0x56, 0x37, 0xce, 0x8a, 0x3b, 0x55, 0xed, 0x40, 0x21, 0x12
};
/* clang-format on */

static const srtp_auth_test_case_t srtp_hmac_long_key_test_case = {
    sizeof(srtp_hmac_long_key_case_key),      /* octets in key */
    srtp_hmac_long_key_case_key,              /* key */
    sizeof(srtp_hmac_long_key_case_data) - 1, /* octets in data (no NUL) */
    srtp_hmac_long_key_case_data,             /* data */
    sizeof(srtp_hmac_long_key_case_tag),      /* octets in tag */
    srtp_hmac_long_key_case_tag,              /* tag */
    &srtp_hmac_test_case_0                    /* next test case */
};

/*
 * srtp_auth_type_t hmac is the hmac metaobject
 */

const srtp_auth_type_t srtp_hmac = {
    srtp_hmac_mbedtls_alloc,       /* */
    srtp_hmac_mbedtls_dealloc,     /* */
    srtp_hmac_mbedtls_init,        /* */
    srtp_hmac_mbedtls_compute,     /* */
    srtp_hmac_mbedtls_update,      /* */
    srtp_hmac_mbedtls_start,       /* */
    srtp_hmac_mbedtls_description, /* */
    &srtp_hmac_long_key_test_case, /* */
    SRTP_HMAC_SHA1                 /* */
};
