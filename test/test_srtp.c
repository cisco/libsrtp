/*
 * test_srtp.c
 *
 * Unit tests for internal srtp functions
 *
 * Cisco Systems, Inc.
 *
 */

/*
 *
 * Copyright (c) 2017, Cisco Systems, Inc.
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

/*
 * libSRTP specific.
 */
#include "../srtp/srtp.c" // Get access to static functions

/*
 * Test specific.
 */
#include "acutest.h"

#ifdef MBEDTLS
#include <psa/crypto.h>
#endif

/*
 * Standard library.
 */

/*
 * Forward declarations for all tests.
 */

void srtp_calc_aead_iv_srtcp_all_zero_input_yield_zero_output(void);
void srtp_calc_aead_iv_srtcp_seq_num_over_0x7FFFFFFF_bad_param(void);
void srtp_calc_aead_iv_srtcp_distinct_iv_per_sequence_number(void);
void srtp_protect_key_hard_limit_stays_expired(void);
void srtp_key_limit_event_reports_selected_mki(void);
void srtp_policy_validate_rejects_oversized_auth_tag(void);
#ifdef HAVE_GCM
void srtp_unprotect_rtcp_aead_rejected_aad_is_not_carried_over(void);
void srtp_unprotect_aead_auth_fail_clears_payload(void);
void srtp_unprotect_aead_cryptex_auth_fail_clears_payload(void);
void srtp_unprotect_rtcp_aead_auth_fail_clears_payload(void);
#endif
#ifdef MBEDTLS
void srtp_hmac_mbedtls_reinit_does_not_leak_key(void);
void srtp_hmac_mbedtls_init_failure_returns_srtp_status(void);
void srtp_aes_gcm_mbedtls_reinit_does_not_leak_key(void);
#endif

/*
 * NULL terminated array of tests.
 * The first item in the array is a char[] which give some information about
 * what is being tested and is displayed to the user during runtime, the second
 * item is the test function.
 */

TEST_LIST = { { "srtp_calc_aead_iv_srtcp_all_zero_input_yield_zero_output()",
                srtp_calc_aead_iv_srtcp_all_zero_input_yield_zero_output },
              { "srtp_calc_aead_iv_srtcp_seq_num_over_0x7FFFFFFF_bad_param()",
                srtp_calc_aead_iv_srtcp_seq_num_over_0x7FFFFFFF_bad_param },
              { "srtp_calc_aead_iv_srtcp_distinct_iv_per_sequence_number()",
                srtp_calc_aead_iv_srtcp_distinct_iv_per_sequence_number },
              { "srtp_protect_key_hard_limit_stays_expired()",
                srtp_protect_key_hard_limit_stays_expired },
              { "srtp_key_limit_event_reports_selected_mki()",
                srtp_key_limit_event_reports_selected_mki },
              { "srtp_policy_validate_rejects_oversized_auth_tag()",
                srtp_policy_validate_rejects_oversized_auth_tag },
#ifdef HAVE_GCM
              { "srtp_unprotect_rtcp_aead_rejected_aad_is_not_carried_over()",
                srtp_unprotect_rtcp_aead_rejected_aad_is_not_carried_over },
              { "srtp_unprotect_aead_auth_fail_clears_payload()",
                srtp_unprotect_aead_auth_fail_clears_payload },
              { "srtp_unprotect_aead_cryptex_auth_fail_clears_payload()",
                srtp_unprotect_aead_cryptex_auth_fail_clears_payload },
              { "srtp_unprotect_rtcp_aead_auth_fail_clears_payload()",
                srtp_unprotect_rtcp_aead_auth_fail_clears_payload },
#endif
#ifdef MBEDTLS
              { "srtp_hmac_mbedtls_reinit_does_not_leak_key()",
                srtp_hmac_mbedtls_reinit_does_not_leak_key },
              { "srtp_hmac_mbedtls_init_failure_returns_srtp_status()",
                srtp_hmac_mbedtls_init_failure_returns_srtp_status },
              { "srtp_aes_gcm_mbedtls_reinit_does_not_leak_key()",
                srtp_aes_gcm_mbedtls_reinit_does_not_leak_key },
#endif
              { 0 } /* End of tests */ };

/*
 * Implementation.
 */

void srtp_calc_aead_iv_srtcp_all_zero_input_yield_zero_output(void)
{
    // Preconditions
    srtp_session_keys_t session_keys;
    v128_t init_vector;
    srtcp_hdr_t header;
    uint32_t sequence_num;

    // Postconditions
    srtp_err_status_t status;
    const v128_t zero_vector = { 0 };

    // Given
    memset(&session_keys, 0, sizeof(srtp_session_keys_t));
    memset(&init_vector, 0, sizeof(v128_t));
    memset(&header, 0, sizeof(srtcp_hdr_t));
    sequence_num = 0x0UL;

    // When
    status = srtp_calc_aead_iv_srtcp(&session_keys, &init_vector, sequence_num,
                                     &header);

    // Then
    TEST_CHECK(status == srtp_err_status_ok);
    TEST_CHECK(memcmp(&zero_vector, &init_vector, sizeof(v128_t)) == 0);
}

void srtp_calc_aead_iv_srtcp_seq_num_over_0x7FFFFFFF_bad_param(void)
{
    // Preconditions
    srtp_session_keys_t session_keys;
    v128_t init_vector;
    srtcp_hdr_t header;
    uint32_t sequence_num;

    // Postconditions
    srtp_err_status_t status;

    // Given
    memset(&session_keys, 0, sizeof(srtp_session_keys_t));
    memset(&init_vector, 0, sizeof(v128_t));
    memset(&header, 0, sizeof(srtcp_hdr_t));
    sequence_num = 0x7FFFFFFFUL + 0x1UL;

    // When
    status = srtp_calc_aead_iv_srtcp(&session_keys, &init_vector, sequence_num,
                                     &header);

    // Then
    TEST_CHECK(status == srtp_err_status_bad_param);
}

/*
 * Regression test for issue #256:
 * Srtcp IV calculation incorrectly masks high bit of sequence number for
 * little-endian platforms.
 * Ensure that for each valid sequence number where the most significant bit is
 * high that we get an expected and unique IV.
 */
void srtp_calc_aead_iv_srtcp_distinct_iv_per_sequence_number(void)
{
#define SAMPLE_COUNT (3)
    // Preconditions
    // Test each significant bit high in each full byte.
    srtp_session_keys_t session_keys;
    srtcp_hdr_t header;
    v128_t output_iv[SAMPLE_COUNT];
    uint32_t sequence_num[SAMPLE_COUNT];
    v128_t final_iv[SAMPLE_COUNT];
    size_t i = 0;
    memset(&output_iv, 0, SAMPLE_COUNT * sizeof(v128_t));
    sequence_num[0] = 0xFF;
    sequence_num[1] = 0xFF00;
    sequence_num[2] = 0xFF0000;

    // Postconditions
    memset(&final_iv, 0, SAMPLE_COUNT * sizeof(v128_t));
    final_iv[0].v8[11] = 0xFF;
    final_iv[1].v8[10] = 0xFF;
    final_iv[2].v8[9] = 0xFF;

    // Given
    memset(&session_keys, 0, sizeof(srtp_session_keys_t));
    memset(&header, 0, sizeof(srtcp_hdr_t));

    // When
    for (i = 0; i < SAMPLE_COUNT; i++) {
        TEST_CHECK(srtp_calc_aead_iv_srtcp(&session_keys, &output_iv[i],
                                           sequence_num[i],
                                           &header) == srtp_err_status_ok);
    }

    // Then all IVs are as expected
    for (i = 0; i < SAMPLE_COUNT; i++) {
        TEST_CHECK(memcmp(&final_iv[i], &output_iv[i], sizeof(v128_t)) == 0);
    }
#undef SAMPLE_COUNT
}

/*
 * Once a master key reaches its hard limit it must not be used again, so
 * srtp_protect() has to keep failing rather than only failing once.
 */
void srtp_protect_key_hard_limit_stays_expired(void)
{
    // Preconditions
    const uint32_t ssrc_value = 0xcafebabe;
    const uint8_t key[SRTP_AES_ICM_128_KEY_LEN_WSALT] = { 0 };
    const srtp_ssrc_t ssrc = { ssrc_specific, ssrc_value };
    srtp_policy_t policy = NULL;
    srtp_t session = NULL;
    srtp_stream_ctx_t *stream;
    uint8_t packet[64];
    srtp_hdr_t *hdr = (srtp_hdr_t *)packet;
    size_t len;

    // Given a stream whose key has one packet left
    TEST_CHECK(srtp_init() == srtp_err_status_ok);
    TEST_CHECK(srtp_policy_create(&policy) == srtp_err_status_ok);
    TEST_CHECK(
        srtp_policy_set_profile(policy, srtp_profile_aes128_cm_sha1_80) ==
        srtp_err_status_ok);
    TEST_CHECK(srtp_policy_set_ssrc(policy, ssrc) == srtp_err_status_ok);
    TEST_CHECK(srtp_policy_add_key(policy, key, SRTP_AES_128_KEY_LEN,
                                   key + SRTP_AES_128_KEY_LEN, SRTP_SALT_LEN,
                                   NULL, 0) == srtp_err_status_ok);
    TEST_CHECK(srtp_create(&session, policy) == srtp_err_status_ok);
    stream = srtp_get_stream(session, htonl(ssrc_value));
    TEST_ASSERT(stream != NULL);
    stream->session_keys[0].limit->num_left = 1;

    memset(packet, 0, sizeof(packet));
    hdr->version = 2;
    hdr->ssrc = htonl(ssrc_value);

    // When the last packet is protected
    hdr->seq = htons(1);
    len = sizeof(packet);
    TEST_CHECK(srtp_protect(session, packet, 32, packet, &len, 0) ==
               srtp_err_status_key_expired);

    // Then the key stays expired for the following packets
    hdr->seq = htons(2);
    len = sizeof(packet);
    TEST_CHECK(srtp_protect(session, packet, 32, packet, &len, 0) ==
               srtp_err_status_key_expired);

    TEST_CHECK(srtp_dealloc(session) == srtp_err_status_ok);
    srtp_policy_destroy(policy);
    TEST_CHECK(srtp_shutdown() == srtp_err_status_ok);
}

static const uint8_t key_limit_event_mki[] = { 0x12, 0x34 };

static void check_key_limit_event_mki(srtp_event_data_t *event)
{
    bool *handler_called = srtp_get_user_data(event->session);
    const uint8_t *mki = NULL;
    size_t mki_len = 0;

    *handler_called = true;
    TEST_CHECK(event->event == event_key_hard_limit);
    if (TEST_CHECK(srtp_event_get_mki(event, &mki, &mki_len) ==
                   srtp_err_status_ok) &&
        TEST_CHECK(mki_len == sizeof(key_limit_event_mki)) &&
        TEST_CHECK(mki != NULL)) {
        TEST_CHECK(memcmp(mki, key_limit_event_mki, mki_len) == 0);
    }
}

void srtp_key_limit_event_reports_selected_mki(void)
{
    const srtp_ssrc_t ssrc = { ssrc_specific, 0xcafebabe };
    const uint8_t first_key[SRTP_AES_128_KEY_LEN] = { 0 };
    const uint8_t second_key[SRTP_AES_128_KEY_LEN] = { 1 };
    const uint8_t salt[SRTP_SALT_LEN] = { 0 };
    const uint8_t first_mki[] = { 0xab, 0xcd };
    srtp_policy_t policy = NULL;
    srtp_t session = NULL;
    uint8_t packet[64] = { 0 };
    srtp_hdr_t *hdr = (srtp_hdr_t *)packet;
    size_t len = sizeof(packet);
    bool handler_called = false;

    TEST_ASSERT(srtp_init() == srtp_err_status_ok);
    TEST_ASSERT(srtp_policy_create(&policy) == srtp_err_status_ok);
    TEST_ASSERT(
        srtp_policy_set_profile(policy, srtp_profile_aes128_cm_sha1_80) ==
        srtp_err_status_ok);
    TEST_ASSERT(srtp_policy_set_ssrc(policy, ssrc) == srtp_err_status_ok);
    TEST_ASSERT(srtp_policy_use_mki(policy, sizeof(key_limit_event_mki)) ==
                srtp_err_status_ok);
    TEST_ASSERT(srtp_policy_add_key(policy, first_key, sizeof(first_key), salt,
                                    sizeof(salt), first_mki,
                                    sizeof(first_mki)) == srtp_err_status_ok);
    TEST_ASSERT(srtp_policy_add_key(policy, second_key, sizeof(second_key),
                                    salt, sizeof(salt), key_limit_event_mki,
                                    sizeof(key_limit_event_mki)) ==
                srtp_err_status_ok);
    TEST_ASSERT(srtp_create(&session, policy) == srtp_err_status_ok);

    srtp_stream_ctx_t *stream = srtp_get_stream(session, htonl(ssrc.value));
    TEST_ASSERT(stream != NULL);
    stream->session_keys[1].limit->num_left = 1;
    srtp_set_user_data(session, &handler_called);
    hdr->version = 2;
    hdr->seq = htons(1);
    hdr->ssrc = htonl(ssrc.value);

    srtp_event_handler_func_t *previous_handler = srtp_event_handler;
    TEST_CHECK(srtp_install_event_handler(check_key_limit_event_mki) ==
               srtp_err_status_ok);
    TEST_CHECK(srtp_protect(session, packet, 32, packet, &len, 1) ==
               srtp_err_status_key_expired);
    TEST_CHECK(handler_called);
    TEST_CHECK(srtp_install_event_handler(previous_handler) ==
               srtp_err_status_ok);

    TEST_CHECK(srtp_dealloc(session) == srtp_err_status_ok);
    srtp_policy_destroy(policy);
    TEST_CHECK(srtp_shutdown() == srtp_err_status_ok);
}

void srtp_policy_validate_rejects_oversized_auth_tag(void)
{
    srtp_policy_t policy;
    uint8_t key[30] = { 0 };

    TEST_CHECK(srtp_policy_create(&policy) == srtp_err_status_ok);
    TEST_CHECK(
        srtp_policy_set_profile(policy, srtp_profile_aes128_cm_sha1_80) ==
        srtp_err_status_ok);
    TEST_CHECK(
        srtp_policy_set_ssrc(policy, (srtp_ssrc_t){ ssrc_any_inbound, 0 }) ==
        srtp_err_status_ok);
    TEST_CHECK(srtp_policy_add_key(policy, key, 16, key + 16, 14, NULL, 0) ==
               srtp_err_status_ok);

    // A tag at the supported maximum is fine
    policy->rtp.auth_tag_len = SRTP_MAX_TAG_LEN;
    policy->rtcp.auth_tag_len = SRTP_MAX_TAG_LEN;
    TEST_CHECK(srtp_policy_validate(policy) == srtp_err_status_ok);

    // An RTP tag past the maximum would overflow tmp_tag in srtp_unprotect()
    policy->rtp.auth_tag_len = SRTP_MAX_TAG_LEN + 1;
    TEST_CHECK(srtp_policy_validate(policy) == srtp_err_status_bad_param);

    // Same for the RTCP tag and srtp_unprotect_rtcp()
    policy->rtp.auth_tag_len = SRTP_MAX_TAG_LEN;
    policy->rtcp.auth_tag_len = SRTP_MAX_TAG_LEN + 1;
    TEST_CHECK(srtp_policy_validate(policy) == srtp_err_status_bad_param);

    srtp_policy_destroy(policy);
}

#ifdef HAVE_GCM
static void create_aead_session(srtp_t *session, uint32_t ssrc, bool cryptex)
{
    static const uint8_t key[SRTP_AES_128_KEY_LEN] = { 0 };
    static const uint8_t salt[SRTP_AEAD_SALT_LEN] = { 0 };
    srtp_policy_t policy;

    TEST_CHECK(srtp_policy_create(&policy) == srtp_err_status_ok);
    TEST_CHECK(srtp_policy_set_profile(policy, srtp_profile_aead_aes_128_gcm) ==
               srtp_err_status_ok);
    TEST_CHECK(
        srtp_policy_set_ssrc(policy, (srtp_ssrc_t){ ssrc_specific, ssrc }) ==
        srtp_err_status_ok);
    TEST_CHECK(srtp_policy_add_key(policy, key, sizeof(key), salt, sizeof(salt),
                                   NULL, 0) == srtp_err_status_ok);
    TEST_CHECK(srtp_policy_set_cryptex(policy, cryptex) == srtp_err_status_ok);
    TEST_CHECK(srtp_create(session, policy) == srtp_err_status_ok);
    srtp_policy_destroy(policy);
}

void srtp_unprotect_rtcp_aead_rejected_aad_is_not_carried_over(void)
{
    // Preconditions
    const uint32_t ssrc = 0xcafebabe;
    srtp_t sender = NULL;
    srtp_t receiver = NULL;
    uint8_t rtcp[64] = { 0 };
    size_t rtcp_len;
    uint8_t srtcp[64] = { 0 };
    size_t srtcp_len = sizeof(srtcp);
    uint8_t forged[2065] = { 0 };
    uint8_t out[sizeof(forged)];
    size_t out_len = sizeof(out);
    uint32_t value;

    TEST_CHECK(srtp_init() == srtp_err_status_ok);
    create_aead_session(&sender, ssrc, false);
    create_aead_session(&receiver, ssrc, false);

    // A sender report protected by the sender
    rtcp[0] = 0x80;
    rtcp[1] = 200;
    rtcp[3] = 6;
    value = htonl(ssrc);
    memcpy(rtcp + 4, &value, sizeof(value));
    TEST_CHECK(srtp_protect_rtcp(sender, rtcp, 28, srtcp, &srtcp_len, 0) ==
               srtp_err_status_ok);

    // An unauthenticated packet with the E bit clear, sized so that its
    // header and payload fit the AAD buffer but the trailer does not
    memcpy(forged, rtcp, 8);
    value = htonl(5);
    memcpy(forged + sizeof(forged) - 16 - 4, &value, sizeof(value));

    // When the receiver rejects it
    TEST_CHECK(srtp_unprotect_rtcp(receiver, forged, sizeof(forged), out,
                                   &out_len) != srtp_err_status_ok);

    // Then the next genuine packet still authenticates
    rtcp_len = sizeof(rtcp);
    TEST_CHECK(srtp_unprotect_rtcp(receiver, srtcp, srtcp_len, rtcp,
                                   &rtcp_len) == srtp_err_status_ok);
    TEST_CHECK(rtcp_len == 28);

    TEST_CHECK(srtp_dealloc(sender) == srtp_err_status_ok);
    TEST_CHECK(srtp_dealloc(receiver) == srtp_err_status_ok);
    TEST_CHECK(srtp_shutdown() == srtp_err_status_ok);
}

static bool all_zero(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (data[i] != 0) {
            return false;
        }
    }
    return true;
}

// The first clear_len octets of the packet are sent unencrypted
static void check_rtp_aead_auth_fail_clears_payload(srtp_t sender,
                                                    srtp_t receiver,
                                                    const uint8_t *rtp,
                                                    size_t rtp_len,
                                                    size_t clear_len,
                                                    bool inplace)
{
    uint8_t srtp[128] = { 0 };
    size_t srtp_len = sizeof(srtp);
    uint8_t forged[128];
    uint8_t buf[128];
    uint8_t *out = inplace ? forged : buf;
    size_t out_len = sizeof(buf);

    // AEAD with cryptex and CSRCs only supports in-place io
    memcpy(srtp, rtp, rtp_len);
    TEST_CHECK(srtp_protect(sender, srtp, rtp_len, srtp, &srtp_len, 0) ==
               srtp_err_status_ok);
    memcpy(forged, srtp, sizeof(forged));
    memset(buf, 0xff, sizeof(buf));

    // When the tag does not verify
    forged[srtp_len - 1] ^= 1;
    TEST_CHECK(srtp_unprotect(receiver, forged, srtp_len, out, &out_len) ==
               srtp_err_status_auth_fail);

    // Then none of the decrypted octets are left in the output
    TEST_CHECK(all_zero(out + clear_len, rtp_len - clear_len));

    // And the genuine packet is still accepted
    out_len = sizeof(srtp);
    TEST_CHECK(srtp_unprotect(receiver, srtp, srtp_len, srtp, &out_len) ==
               srtp_err_status_ok);
    TEST_CHECK(out_len == rtp_len);
    TEST_CHECK(memcmp(srtp, rtp, rtp_len) == 0);
}

void srtp_unprotect_aead_auth_fail_clears_payload(void)
{
    // Preconditions
    const uint32_t ssrc = 0xcafebabe;
    srtp_t sender = NULL;
    srtp_t receiver = NULL;
    uint8_t rtp[12 + 40] = { 0 };
    srtp_hdr_t *hdr = (srtp_hdr_t *)rtp;

    TEST_CHECK(srtp_init() == srtp_err_status_ok);
    create_aead_session(&sender, ssrc, false);
    create_aead_session(&receiver, ssrc, false);

    hdr->version = 2;
    hdr->ssrc = htonl(ssrc);
    memset(rtp + octets_in_rtp_header, 0xab, 40);

    hdr->seq = htons(1);
    check_rtp_aead_auth_fail_clears_payload(sender, receiver, rtp, sizeof(rtp),
                                            octets_in_rtp_header, true);
    hdr->seq = htons(2);
    check_rtp_aead_auth_fail_clears_payload(sender, receiver, rtp, sizeof(rtp),
                                            octets_in_rtp_header, false);

    TEST_CHECK(srtp_dealloc(sender) == srtp_err_status_ok);
    TEST_CHECK(srtp_dealloc(receiver) == srtp_err_status_ok);
    TEST_CHECK(srtp_shutdown() == srtp_err_status_ok);
}

void srtp_unprotect_aead_cryptex_auth_fail_clears_payload(void)
{
    // Preconditions
    const uint32_t ssrc = 0xcafebabe;
    const size_t clear_len = octets_in_rtp_header + octets_in_rtp_xtn_hdr;
    srtp_t sender = NULL;
    srtp_t receiver = NULL;
    // One CSRC, a one-word header extension and the payload, all encrypted.
    // In place, the extension header is moved in front of the CSRC.
    uint8_t rtp[12 + 4 + 4 + 4 + 40];
    srtp_hdr_t *hdr = (srtp_hdr_t *)rtp;
    const uint8_t xtn_hdr[4] = { 0xbe, 0xde, 0x00, 0x01 };

    TEST_CHECK(srtp_init() == srtp_err_status_ok);
    create_aead_session(&sender, ssrc, true);
    create_aead_session(&receiver, ssrc, true);

    memset(rtp, 0xab, sizeof(rtp));
    memset(rtp, 0, octets_in_rtp_header);
    hdr->version = 2;
    hdr->x = 1;
    hdr->cc = 1;
    hdr->seq = htons(1);
    hdr->ssrc = htonl(ssrc);
    memcpy(rtp + octets_in_rtp_header + 4, xtn_hdr, sizeof(xtn_hdr));

    check_rtp_aead_auth_fail_clears_payload(sender, receiver, rtp, sizeof(rtp),
                                            clear_len, true);

    TEST_CHECK(srtp_dealloc(sender) == srtp_err_status_ok);
    TEST_CHECK(srtp_dealloc(receiver) == srtp_err_status_ok);
    TEST_CHECK(srtp_shutdown() == srtp_err_status_ok);
}

void srtp_unprotect_rtcp_aead_auth_fail_clears_payload(void)
{
    // Preconditions
    const uint32_t ssrc = 0xcafebabe;
    srtp_t sender = NULL;
    srtp_t receiver = NULL;
    uint8_t rtcp[28] = { 0x80, 200, 0, 6 };
    const size_t payload_len = sizeof(rtcp) - octets_in_rtcp_header;
    const uint32_t value = htonl(ssrc);

    TEST_CHECK(srtp_init() == srtp_err_status_ok);
    create_aead_session(&sender, ssrc, false);
    create_aead_session(&receiver, ssrc, false);

    memcpy(rtcp + 4, &value, sizeof(value));
    memset(rtcp + octets_in_rtcp_header, 0xab, payload_len);

    for (int inplace = 0; inplace < 2; inplace++) {
        uint8_t srtcp[64] = { 0 };
        size_t srtcp_len = sizeof(srtcp);
        uint8_t forged[64];
        uint8_t buf[64];
        uint8_t *out = inplace ? forged : buf;
        size_t out_len = sizeof(buf);

        TEST_CHECK(srtp_protect_rtcp(sender, rtcp, sizeof(rtcp), srtcp,
                                     &srtcp_len, 0) == srtp_err_status_ok);
        memcpy(forged, srtcp, sizeof(forged));
        memset(buf, 0xff, sizeof(buf));

        // When the tag, which is followed by the trailer, does not verify
        forged[srtcp_len - sizeof(srtcp_trailer_t) - 1] ^= 1;
        TEST_CHECK(srtp_unprotect_rtcp(receiver, forged, srtcp_len, out,
                                       &out_len) == srtp_err_status_auth_fail);

        // Then none of the decrypted octets are left in the output
        TEST_CHECK(all_zero(out + octets_in_rtcp_header, payload_len));

        // And the genuine packet is still accepted
        out_len = sizeof(srtcp);
        TEST_CHECK(srtp_unprotect_rtcp(receiver, srtcp, srtcp_len, srtcp,
                                       &out_len) == srtp_err_status_ok);
        TEST_CHECK(out_len == sizeof(rtcp));
        TEST_CHECK(memcmp(srtcp, rtcp, sizeof(rtcp)) == 0);
    }

    TEST_CHECK(srtp_dealloc(sender) == srtp_err_status_ok);
    TEST_CHECK(srtp_dealloc(receiver) == srtp_err_status_ok);
    TEST_CHECK(srtp_shutdown() == srtp_err_status_ok);
}
#endif

#ifdef MBEDTLS
static size_t psa_volatile_key_count(void)
{
    mbedtls_psa_stats_t stats;
    mbedtls_psa_get_stats(&stats);
    return stats.MBEDTLS_PRIVATE(volatile_slots);
}

void srtp_hmac_mbedtls_reinit_does_not_leak_key(void)
{
    // Preconditions
    srtp_auth_t *auth = NULL;
    const uint8_t key[20] = { 0 };
    size_t keys_before;

    TEST_CHECK(srtp_init() == srtp_err_status_ok);
    TEST_CHECK(srtp_crypto_kernel_alloc_auth(SRTP_HMAC_SHA1, &auth, sizeof(key),
                                             10) == srtp_err_status_ok);
    keys_before = psa_volatile_key_count();

    // When the same auth is keyed twice
    TEST_CHECK(srtp_auth_init(auth, key) == srtp_err_status_ok);
    TEST_CHECK(srtp_auth_init(auth, key) == srtp_err_status_ok);

    // Then only one key is held
    TEST_CHECK(psa_volatile_key_count() == keys_before + 1);

    TEST_CHECK(srtp_auth_dealloc(auth) == srtp_err_status_ok);
    TEST_CHECK(psa_volatile_key_count() == keys_before);
    TEST_CHECK(srtp_shutdown() == srtp_err_status_ok);
}

void srtp_hmac_mbedtls_init_failure_returns_srtp_status(void)
{
    // Preconditions
    srtp_auth_t *auth = NULL;
    const uint8_t key[20] = { 0 };
    srtp_err_status_t status;

    TEST_CHECK(srtp_init() == srtp_err_status_ok);
    // PSA rejects a zero-length HMAC key
    TEST_CHECK(srtp_crypto_kernel_alloc_auth(SRTP_HMAC_SHA1, &auth, 0, 10) ==
               srtp_err_status_ok);

    // When
    status = srtp_auth_init(auth, key);

    // Then the PSA error is mapped to a libSRTP status
    TEST_CHECK(status == srtp_err_status_auth_fail);

    TEST_CHECK(srtp_auth_dealloc(auth) == srtp_err_status_ok);
    TEST_CHECK(srtp_shutdown() == srtp_err_status_ok);
}

void srtp_aes_gcm_mbedtls_reinit_does_not_leak_key(void)
{
    // Preconditions
    srtp_cipher_t *cipher = NULL;
    const uint8_t key[SRTP_AES_GCM_128_KEY_LEN_WSALT] = { 0 };
    size_t keys_before;

    TEST_CHECK(srtp_init() == srtp_err_status_ok);
    TEST_CHECK(srtp_crypto_kernel_alloc_cipher(SRTP_AES_GCM_128, &cipher,
                                               SRTP_AES_GCM_128_KEY_LEN_WSALT,
                                               16) == srtp_err_status_ok);
    keys_before = psa_volatile_key_count();

    // When the same cipher is keyed twice
    TEST_CHECK(srtp_cipher_init(cipher, key) == srtp_err_status_ok);
    TEST_CHECK(srtp_cipher_init(cipher, key) == srtp_err_status_bad_param);

    // Then the first key is unchanged and no second key was imported
    TEST_CHECK(psa_volatile_key_count() == keys_before + 1);

    TEST_CHECK(srtp_cipher_dealloc(cipher) == srtp_err_status_ok);
    TEST_CHECK(psa_volatile_key_count() == keys_before);
    TEST_CHECK(srtp_shutdown() == srtp_err_status_ok);
}
#endif
