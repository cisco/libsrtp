/*
 * Builds RTP packets from a structured input, protects and unprotects them.
 * Checks the round trip and that RFC 6904 encrypts exactly the listed
 * extension elements.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "srtp.h"

#define MAX_XTN 1024
#define MAX_PAYLOAD 1500
#define MAX_PKT (12 + 15 * 4 + 4 + MAX_XTN + MAX_PAYLOAD + 256)

typedef struct {
    const uint8_t *p;
    size_t n;
} input_t;

static uint8_t u8(input_t *in)
{
    if (in->n == 0) {
        return 0;
    }
    in->n--;
    return *in->p++;
}

static uint16_t u16(input_t *in)
{
    uint16_t v = u8(in);
    return (uint16_t)(v << 8 | u8(in));
}

static uint32_t u32(input_t *in)
{
    uint32_t v = u16(in);
    return v << 16 | u16(in);
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = v >> 8;
    p[1] = v & 0xff;
}

static void put32(uint8_t *p, uint32_t v)
{
    put16(p, v >> 16);
    put16(p + 2, v & 0xffff);
}

static const srtp_profile_t profiles[] = {
    srtp_profile_aes128_cm_sha1_80, srtp_profile_aes128_cm_sha1_32,
    srtp_profile_aes256_cm_sha1_80, srtp_profile_null_sha1_80,
    srtp_profile_aead_aes_128_gcm,  srtp_profile_aead_aes_256_gcm,
};

typedef struct {
    srtp_profile_t profile;
    uint32_t ssrc;
    uint8_t ids[8];
    int id_count;
    int cryptex;
} cfg_t;

static uint8_t master_key[64];
static int report_only;

/* ROUNDTRIP_REPORT_ONLY=1 keeps exploring past oracle failures. */
static void oracle_failed(const char *what, long v)
{
    fprintf(stderr, "oracle: %s (%ld)\n", what, v);
    if (!report_only) {
        abort();
    }
}

static srtp_t make_session(const cfg_t *c)
{
    srtp_policy_t p = NULL;
    srtp_t s = NULL;
    srtp_ssrc_t ssrc = { ssrc_specific, c->ssrc };

    if (srtp_policy_create(&p)) {
        return NULL;
    }
    srtp_policy_set_profile(p, c->profile);
    srtp_policy_set_ssrc(p, ssrc);
    srtp_policy_add_key(
        p, master_key, srtp_profile_get_master_key_length(c->profile),
        master_key + 32, srtp_profile_get_master_salt_length(c->profile), NULL,
        0);
    srtp_policy_set_window_size(p, 128);
    srtp_policy_set_allow_repeat_tx(p, true);
    srtp_policy_set_cryptex(p, c->cryptex);
    for (int i = 0; i < c->id_count; i++) {
        srtp_policy_add_enc_hdr_xtnd_id(p, c->ids[i]);
    }
    if (srtp_create(&s, p)) {
        s = NULL;
    }
    srtp_policy_destroy(p);
    return s;
}

static int id_listed(const cfg_t *c, int id)
{
    for (int i = 0; i < c->id_count; i++) {
        if (c->ids[i] == id) {
            return 1;
        }
    }
    return 0;
}

/* RFC 8285 parse of the extension body; marks octets RFC 6904 encrypts. */
static int reference_mask(const cfg_t *c,
                          uint16_t profile,
                          const uint8_t *b,
                          size_t len,
                          uint8_t *mask)
{
    size_t hl, i = 0;

    memset(mask, 0, len);
    if (profile == 0xbede) {
        hl = 1;
    } else if ((profile & 0xfff0) == 0x1000) {
        hl = 2;
    } else {
        return -1;
    }
    while (i < len) {
        size_t dl;
        int id;

        if (b[i] == 0) {
            i++;
            continue;
        }
        if (hl == 1) {
            id = b[i] >> 4;
            if (id == 0 || id == 15) {
                break;
            }
            dl = (b[i] & 0x0f) + 1;
        } else {
            if (len - i < 2) {
                return -1;
            }
            id = b[i];
            dl = b[i + 1];
        }
        i += hl;
        if (dl > len - i) {
            return -1;
        }
        if (dl > 0 && id_listed(c, id)) {
            memset(mask + i, 1, dl);
        }
        i += dl;
    }
    return 0;
}

static size_t build_rtp(uint8_t *pkt,
                        uint8_t first,
                        uint16_t seq,
                        uint32_t ssrc,
                        uint16_t xprofile,
                        const uint8_t *xtn,
                        size_t xtn_len)
{
    pkt[0] = first;
    pkt[1] = 96;
    put16(pkt + 2, seq);
    put32(pkt + 4, 0x12345678);
    put32(pkt + 8, ssrc);
    put16(pkt + 12, xprofile);
    put16(pkt + 14, (uint16_t)(xtn_len / 4));
    memcpy(pkt + 16, xtn, xtn_len);
    memset(pkt + 16 + xtn_len, 0xaa, 20);
    return 16 + xtn_len + 20;
}

/* Learns the RFC 6904 keystream from packets with the same index. */
static int learn_keystream(const cfg_t *c,
                           srtp_t tx,
                           uint16_t seq,
                           size_t need,
                           uint8_t *ks,
                           uint8_t *known)
{
    static uint8_t xtn[MAX_XTN + 600], pkt[MAX_XTN + 600 + 64],
        out[sizeof(pkt) + SRTP_MAX_TRAILER_LEN];
    int id = c->ids[0];

    memset(known, 0, need);
    for (int layout = 0; layout < 3; layout++) {
        size_t xl = 0, pos = 0;
        uint16_t xprofile = layout == 2 ? 0xbede : 0x1000;
        uint8_t mask[sizeof(xtn)];

        memset(xtn, 0, sizeof(xtn));
        if (layout == 2) {
            if (id < 1 || id > 14) {
                continue;
            }
            xtn[0] = (uint8_t)(id << 4 | 15);
            xl = 20;
        } else {
            while (pos < need + 2) {
                size_t dl = (layout == 1 && pos == 0) ? 253 : 255;
                xtn[pos] = (uint8_t)id;
                xtn[pos + 1] = (uint8_t)dl;
                pos += 2 + dl;
            }
            xl = (pos + 3) & ~(size_t)3;
        }
        if (reference_mask(c, xprofile, xtn, xl, mask)) {
            return -1;
        }
        size_t len = build_rtp(pkt, 0x90, seq, c->ssrc, xprofile, xtn, xl);
        size_t out_len = sizeof(out);
        if (srtp_protect(tx, pkt, len, out, &out_len, 0) !=
            srtp_err_status_ok) {
            return -1;
        }
        for (size_t i = 0; i < need && i < xl; i++) {
            if (!mask[i]) {
                continue;
            }
            if (known[i] && ks[i] != out[16 + i]) {
                oracle_failed("keystream differs between layouts", (long)i);
            }
            ks[i] = out[16 + i];
            known[i] = 1;
        }
    }
    return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    for (size_t i = 0; i < sizeof(master_key); i++) {
        master_key[i] = (uint8_t)(i * 7 + 1);
    }
    report_only = getenv("ROUNDTRIP_REPORT_ONLY") != NULL;
    if (srtp_init()) {
        abort();
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    input_t in = { data, size };
    cfg_t tx_cfg, rx_cfg;
    uint8_t flags, mode;
    uint8_t xtn[MAX_XTN + 4];
    size_t xtn_len = 0;
    uint16_t xprofile = 0;
    int length_lies = 0;

    memset(&tx_cfg, 0, sizeof(tx_cfg));
    tx_cfg.profile =
        profiles[u8(&in) % (sizeof(profiles) / sizeof(profiles[0]))];
    if (!srtp_profile_supported(tx_cfg.profile)) {
        return 0;
    }
    tx_cfg.ssrc = u32(&in);
    flags = u8(&in);
    tx_cfg.cryptex = flags & 1;
    tx_cfg.id_count = (flags >> 1) % 5;
    for (int i = 0; i < tx_cfg.id_count; i++) {
        tx_cfg.ids[i] = u8(&in);
    }
    if (tx_cfg.id_count) {
        tx_cfg.ids[0] = 1 + tx_cfg.ids[0] % 14;
    }

    mode = u8(&in);
    rx_cfg = tx_cfg;
    if (mode & 1) {
        rx_cfg.cryptex ^= 1;
    }
    if (mode & 2) {
        rx_cfg.id_count = 0;
    }
    int same_policy = !(mode & 3);
    int mutate = mode & 4;
    int truncate = mode & 8;

    uint8_t b0 = u8(&in);
    uint8_t b1 = u8(&in);
    uint16_t seq = u16(&in);
    uint32_t ts = u32(&in);
    int cc = b0 & 0x0f;
    int x = (b0 >> 4) & 1;
    int p = (b0 >> 5) & 1;

    static uint8_t pkt[MAX_PKT];
    size_t off = 12;
    pkt[0] = (uint8_t)(0x80 | p << 5 | x << 4 | cc);
    pkt[1] = b1;
    put16(pkt + 2, seq);
    put32(pkt + 4, ts);
    put32(pkt + 8, tx_cfg.ssrc);
    for (int i = 0; i < cc; i++) {
        uint8_t sel = u8(&in);
        uint32_t v = u32(&in);
        if (sel % 3 == 1) {
            v = 0xbede0000 | (v & 0xffff);
        } else if (sel % 3 == 2) {
            v = 0x10000000 | (v & 0xffff);
        }
        put32(pkt + off, v);
        off += 4;
    }

    if (x) {
        uint8_t sel = u8(&in);
        static const uint16_t xprofiles[] = { 0xbede, 0x1000, 0xc0de, 0xc2de };
        xprofile = sel < 4 ? xprofiles[sel]
                           : (sel < 8 ? 0x1000 | (sel & 0xf) : u16(&in));
        int two_byte = (xprofile & 0xfff0) == 0x1000 || xprofile == 0xc2de;
        int ops = u8(&in) % 16;
        for (int i = 0; i < ops && xtn_len < MAX_XTN - 260; i++) {
            uint8_t op = u8(&in);
            switch (op % 4) {
            case 0: /* padding */
                for (int k = 0; k < 1 + (op >> 2) % 4; k++) {
                    xtn[xtn_len++] = 0;
                }
                break;
            case 1: /* element */
            case 2: {
                uint8_t id = u8(&in);
                size_t dl;
                if (two_byte) {
                    dl = u8(&in);
                    xtn[xtn_len++] = id;
                    xtn[xtn_len++] = (uint8_t)dl;
                } else {
                    dl = 1 + (id & 0x0f);
                    xtn[xtn_len++] = id;
                }
                for (size_t k = 0; k < dl; k++) {
                    xtn[xtn_len++] = u8(&in);
                }
                break;
            }
            case 3: /* raw octets */
                for (int k = 0; k < 1 + (op >> 2) % 8; k++) {
                    xtn[xtn_len++] = u8(&in);
                }
                break;
            }
        }
        while (xtn_len % 4) {
            xtn[xtn_len++] = 0;
        }
        uint16_t words = (uint16_t)(xtn_len / 4);
        uint8_t delta = u8(&in);
        if (delta >= 0xf0) {
            words = (uint16_t)(words + (delta & 0x0f) - 8);
            length_lies = 1;
        }
        put16(pkt + off, xprofile);
        put16(pkt + off + 2, words);
        memcpy(pkt + off + 4, xtn, xtn_len);
        off += 4 + xtn_len;
    }
    size_t xtn_off = off - xtn_len;

    size_t payload_len = u16(&in) % MAX_PAYLOAD;
    for (size_t i = 0; i < payload_len; i++) {
        pkt[off++] = u8(&in);
    }
    if (p) {
        uint8_t pad = u8(&in);
        size_t n = pad == 0 ? 1 : (pad & 0x3f) + 1;
        memset(pkt + off, 0, n);
        off += n;
        pkt[off - 1] = (pad & 0x80) ? pad : (uint8_t)n;
    }

    srtp_t tx = make_session(&tx_cfg);
    srtp_t rx = make_session(&rx_cfg);
    srtp_t ref = make_session(&tx_cfg);
    if (!tx || !rx || !ref) {
        abort();
    }

    uint8_t *plain = malloc(off);
    memcpy(plain, pkt, off);
    size_t len = off + SRTP_MAX_TRAILER_LEN;
    uint8_t *prot = malloc(len);
    srtp_err_status_t st = srtp_protect(tx, plain, off, prot, &len, 0);

    if (st == srtp_err_status_ok && x && !length_lies && !tx_cfg.cryptex &&
        tx_cfg.id_count &&
        (xprofile == 0xbede || (xprofile & 0xfff0) == 0x1000)) {
        static uint8_t mask[MAX_XTN], ks[MAX_XTN], known[MAX_XTN];
        if (reference_mask(&tx_cfg, xprofile, xtn, xtn_len, mask) == 0 &&
            learn_keystream(&tx_cfg, ref, seq, xtn_len, ks, known) == 0) {
            for (size_t i = 0; i < xtn_off; i++) {
                if (prot[i] != plain[i]) {
                    oracle_failed("header octet changed", (long)i);
                }
            }
            for (size_t i = 0; i < xtn_len; i++) {
                uint8_t got = prot[xtn_off + i] ^ plain[xtn_off + i];
                if (!mask[i] && got != 0) {
                    oracle_failed("unlisted extension octet changed", (long)i);
                }
                if (mask[i] && known[i] && got != ks[i]) {
                    oracle_failed("extension octet has wrong keystream",
                                  (long)i);
                }
            }
        }
    }

    if (st == srtp_err_status_ok) {
        size_t rlen = len;
        if (truncate && rlen > 0) {
            rlen = u16(&in) % rlen;
        }
        uint8_t *rcv = malloc(rlen ? rlen : 1);
        memcpy(rcv, prot, rlen);
        if (mutate && rlen > 0) {
            uint16_t at = u16(&in);
            rcv[at % rlen] ^= (uint8_t)(u8(&in) | 1);
        }
        uint8_t *dec = malloc(rlen ? rlen : 1);
        size_t dlen = rlen;
        srtp_err_status_t rst = srtp_unprotect(rx, rcv, rlen, dec, &dlen);
        if (same_policy && !mutate && !truncate) {
            if (rst != srtp_err_status_ok) {
                oracle_failed("unprotect failed after protect", rst);
            }
            if (dlen != off || memcmp(dec, plain, off) != 0) {
                oracle_failed("round trip mismatch", (long)dlen);
            }
        }
        free(rcv);
        free(dec);
    }

    free(plain);
    free(prot);
    srtp_dealloc(tx);
    srtp_dealloc(rx);
    srtp_dealloc(ref);
    return 0;
}
