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

typedef struct {
    psa_mac_operation_t op;
    psa_key_id_t key_id;
} psa_hmac_ctx_t;

static void srtp_hmac_psa_abort_work(psa_hmac_ctx_t *state)
{
    psa_mac_abort(&state->op);
}

/* Start this packet's MAC */
static srtp_err_status_t srtp_hmac_psa_begin(psa_hmac_ctx_t *state)
{
    psa_status_t status;

    srtp_hmac_psa_abort_work(state); /* idempotent, safe on first use */
    state->op = psa_mac_operation_init();
    status = psa_mac_sign_setup(&state->op, state->key_id,
                                PSA_ALG_HMAC(PSA_ALG_SHA_1));
    if (status != PSA_SUCCESS) {
        srtp_hmac_psa_abort_work(state);
        return srtp_err_status_auth_fail;
    }
    return srtp_err_status_ok;
}

/* Add message bytes to this packet's MAC */
static psa_status_t srtp_hmac_psa_update_work(psa_hmac_ctx_t *state,
                                              const uint8_t *message,
                                              size_t len)
{
    return psa_mac_update(&state->op, message, len);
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
        state->key_id = PSA_KEY_ID_NULL;
        state->op = psa_mac_operation_init();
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
        psa_mac_abort(&hmac_ctx->op);
        psa_destroy_key(hmac_ctx->key_id);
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
    psa_status_t status;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;

    if (key_len < 0) {
        return srtp_err_status_bad_param;
    }

    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    /* SIGN_HASH is the PSA 1.0 baseline accepted by psa_mac_sign_setup;
     * SIGN_MESSAGE was added in 1.1 as a superset. Set both so the import
     * works on PSA 1.0 drivers (TF-M secure-image builds) as well as on
     * mainline mbedTLS 4. */
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH |
                                       PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_1));

    if (state->key_id != PSA_KEY_ID_NULL) {
        psa_destroy_key(state->key_id);
        state->key_id = PSA_KEY_ID_NULL;
    }

    status = psa_import_key(&attr, key, (size_t)key_len, &state->key_id);
    if (status != PSA_SUCCESS) {
        debug_print(srtp_mod_hmac, "psa_import_key failed: %d", status);
        return srtp_err_status_auth_fail;
    }

    /* Prime the operation so update()/finish() can be called without start().
     */
    if (srtp_hmac_psa_begin(state) != srtp_err_status_ok) {
        /* Free the freshly imported key so we don't leak the slot if the
         * caller treats auth_fail as fatal and skips dealloc. */
        psa_destroy_key(state->key_id);
        state->key_id = PSA_KEY_ID_NULL;
        debug_print0(srtp_mod_hmac, "psa_mac_sign_setup failed");
        return srtp_err_status_auth_fail;
    }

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

/* This packet's tag */
static psa_status_t srtp_hmac_psa_finish(psa_hmac_ctx_t *state,
                                         uint8_t tag[SHA1_DIGEST_SIZE])
{
    return srtp_hmac_psa_mac_finish(&state->op, tag);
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
