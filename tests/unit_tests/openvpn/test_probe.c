/*
 *  OpenVPN -- An application to securely tunnel IP networks
 *             over a single TCP/UDP port, with support for SSL/TLS-based
 *             session authentication and key exchange,
 *             packet encryption, packet authentication, and
 *             packet compression.
 *
 *  Copyright (C) 2002-2026 OpenVPN Inc <sales@openvpn.net>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2
 *  as published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License along
 *  with this program; if not, see <https://www.gnu.org/licenses/>.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "syshead.h"

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

#include "control_msg.h"
#include "socket_util.h"
#include "probe.h"
#include "test_common.h"
#include "test_probe.h"

/* Write a probe request TLV and read it back; the fields must survive the
 * round trip and the whole buffer must be consumed. */
void
test_probe_request_roundtrip(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    const struct probe_request in = {
        .request_id = 0xdeadbeefcafef00dULL,
        .timestamp = 0x0123456789abcdefULL,
        .flags = PROBE_REQUEST_FLAG_PROBE_ONLY,
    };
    assert_true(probe_request_write(&buf, &in));
    assert_int_equal(BLEN(&buf), CTRL_MSG_TLV_HEADER_LEN + PROBE_REQUEST_LEN);

    struct ctrl_msg_tlv_header hdr;
    assert_true(ctrl_msg_tlv_peek_header(&buf, &hdr));
    assert_int_equal(hdr.type, TLV_TYPE_PROBE_REQUEST);
    assert_false(hdr.optional);
    assert_int_equal(hdr.value_len, PROBE_REQUEST_LEN);

    struct buffer value;
    assert_true(ctrl_msg_tlv_next(&buf, &hdr, &value));
    assert_int_equal(BLEN(&value), PROBE_REQUEST_LEN);

    struct probe_request out = { 0 };
    assert_true(probe_request_read(&value, &out));
    assert_true(in.request_id == out.request_id);
    assert_true(in.timestamp == out.timestamp);
    assert_int_equal(in.flags, out.flags);
    /* the scan consumed header and value alike */
    assert_int_equal(BLEN(&buf), 0);

    gc_free(&gc);
}

/* The probe request wire format is locked to the field order of the spec
 * (request_id, timestamp, flags), big-endian. */
void
test_probe_request_wire_format(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    const struct probe_request in = {
        .request_id = 0x1122334455667788ULL,
        .timestamp = 0x0102030405060708ULL,
        .flags = 0,
    };
    assert_true(probe_request_write(&buf, &in));

    /* clang-format off */
    const uint8_t expected[] = {
        0x00, 0x02,                                     /* TLV type 2, not optional */
        0x00, 0x14,                                     /* TLV value length = 20 */
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, /* request_id */
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, /* timestamp */
        0x00, 0x00, 0x00, 0x00,                         /* flags */
    };
    /* clang-format on */
    assert_int_equal(BLEN(&buf), sizeof(expected));
    assert_memory_equal(BPTR(&buf), expected, sizeof(expected));

    gc_free(&gc);
}

/* Write a probe reply TLV and read it back. */
void
test_probe_reply_roundtrip(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    const struct probe_reply in = {
        .request_id = 0x1122334455667788ULL,
        .priority = 10,
        .weight = 100,
        .max_latency_diff = 25,
        .connect_lifetime = 30,
        .flags = PROBE_REPLY_FLAG_RESEND_WKC,
    };

    assert_true(probe_reply_write(&buf, &in));
    assert_int_equal(BLEN(&buf), CTRL_MSG_TLV_HEADER_LEN + PROBE_REPLY_LEN);

    struct ctrl_msg_tlv_header hdr;
    assert_true(ctrl_msg_tlv_peek_header(&buf, &hdr));
    assert_int_equal(hdr.type, TLV_TYPE_PROBE_REPLY);
    assert_false(hdr.optional);
    assert_int_equal(hdr.value_len, PROBE_REPLY_LEN);

    struct buffer value;
    assert_true(ctrl_msg_tlv_next(&buf, &hdr, &value));

    struct probe_reply out = { 0 };
    assert_true(probe_reply_read(&value, &out));
    assert_true(in.request_id == out.request_id);
    assert_int_equal(in.priority, out.priority);
    assert_int_equal(in.weight, out.weight);
    assert_int_equal(in.max_latency_diff, out.max_latency_diff);
    assert_int_equal(in.connect_lifetime, out.connect_lifetime);
    assert_int_equal(in.flags, out.flags);
    assert_int_equal(BLEN(&buf), 0);

    gc_free(&gc);
}

/* The probe reply wire format is locked to the field order of the spec
 * (request_id, priority, weight, max_latency_diff, connect_lifetime, flags),
 * big-endian. */
void
test_probe_reply_wire_format(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    const struct probe_reply in = {
        .request_id = 0x1122334455667788ULL,
        .priority = 10,
        .weight = 100,
        .max_latency_diff = 25,
        .connect_lifetime = 30,
        .flags = PROBE_REPLY_FLAG_RESEND_WKC,
    };

    assert_true(probe_reply_write(&buf, &in));

    /* clang-format off */
    const uint8_t expected[] = {
        0x00, 0x03,                                     /* TLV type 3, not optional */
        0x00, 0x12,                                     /* TLV value length = 18 */
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, /* request_id */
        0x00, 0x0a,                                     /* priority = 10 */
        0x00, 0x64,                                     /* weight = 100 */
        0x00, 0x19,                                     /* max_latency_diff = 25 */
        0x00, 0x1e,                                     /* connect_lifetime = 30 */
        0x00, 0x01,                                     /* flags = RESEND_WKC */
    };
    /* clang-format on */
    assert_int_equal(BLEN(&buf), sizeof(expected));
    assert_memory_equal(BPTR(&buf), expected, sizeof(expected));

    gc_free(&gc);
}

/* A TLV with a longer-than-known value must still parse: the known fields are
 * read and the trailing bytes are skipped. Flag bits we do not know are kept
 * rather than rejected, for the same forward compatibility. */
void
test_probe_request_forward_compat(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    const uint16_t extended_len = PROBE_REQUEST_LEN + 4;
    assert_true(ctrl_msg_tlv_write_header(&buf, TLV_TYPE_PROBE_REQUEST, false, extended_len));
    assert_true(buf_write_u64(&buf, 7));             /* request_id */
    assert_true(buf_write_u64(&buf, 0xdeadbeefULL)); /* timestamp */
    assert_true(buf_write_u32(&buf, 0x80000000));    /* flags, unknown bit set */
    assert_true(buf_write_u32(&buf, 0x11223344));    /* unknown trailing field */

    struct ctrl_msg_tlv_header hdr;
    struct buffer value;
    assert_true(ctrl_msg_tlv_next(&buf, &hdr, &value));
    assert_int_equal(BLEN(&value), extended_len);

    struct probe_request out = { 0 };
    assert_true(probe_request_read(&value, &out));
    assert_true(out.request_id == 7);
    assert_true(out.timestamp == 0xdeadbeefULL);
    assert_true(out.flags == 0x80000000);
    /* the unknown trailing field must have been consumed from the payload */
    assert_int_equal(BLEN(&buf), 0);

    gc_free(&gc);
}

/* A value shorter than the mandatory fields must be rejected, even when it
 * holds enough bytes for some of the individual fields to read successfully. */
void
test_probe_request_too_short(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    /* 8 of the 20 mandatory value bytes: enough for the request_id alone */
    assert_true(buf_write_u64(&buf, 0xdeadbeefULL));

    struct probe_request out = { 0 };
    assert_false(probe_request_read(&buf, &out));

    gc_free(&gc);
}

/* The same for the reply, one u16 short of its 18 mandatory bytes. */
void
test_probe_reply_too_short(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    assert_true(buf_write_u64(&buf, 1));
    for (int i = 0; i < 4; i++)
    {
        assert_true(buf_write_u16(&buf, 0));
    }

    struct probe_reply out = { 0 };
    assert_false(probe_reply_read(&buf, &out));

    gc_free(&gc);
}

/* The flag combinations the protocol rules out must be rejected: the other
 * addresses of a remote cannot be both the same server and distinct ones, and
 * a shared connect_lifetime needs them to have been called equal. */
void
test_probe_reply_flags_contradict(void **state)
{
    struct gc_arena gc = gc_new();
    const uint16_t bad[] = {
        PROBE_REPLY_FLAG_ADDRS_EQUAL | PROBE_REPLY_FLAG_PROBE_MORE,
        PROBE_REPLY_FLAG_LIFETIME_SHARED,
        PROBE_REPLY_FLAG_LIFETIME_SHARED | PROBE_REPLY_FLAG_PROBE_MORE,
    };
    const uint16_t good[] = {
        0,
        PROBE_REPLY_FLAG_ADDRS_EQUAL,
        PROBE_REPLY_FLAG_PROBE_MORE,
        PROBE_REPLY_FLAG_ADDRS_EQUAL | PROBE_REPLY_FLAG_LIFETIME_SHARED,
    };

    for (size_t i = 0; i < SIZE(bad) + SIZE(good); i++)
    {
        const bool expect_ok = i >= SIZE(bad);
        const uint16_t flags = expect_ok ? good[i - SIZE(bad)] : bad[i];

        struct buffer buf = alloc_buf_gc(128, &gc);
        const struct probe_reply in = { .request_id = 1, .flags = flags };
        assert_true(probe_reply_write(&buf, &in));

        struct ctrl_msg_tlv_header hdr;
        struct buffer value;
        assert_true(ctrl_msg_tlv_next(&buf, &hdr, &value));

        struct probe_reply out = { 0 };
        assert_int_equal(probe_reply_read(&value, &out), expect_ok);
    }

    gc_free(&gc);
}

/* A TLV header claiming more value bytes than the payload holds must be
 * rejected by the scan rather than reported as found -- for the TLV being
 * looked for as much as for one that would merely be skipped. */
void
test_probe_find_value_truncated(void **state)
{
    struct gc_arena gc = gc_new();
    struct probe_request out = { 0 };

    /* the wanted TLV declares 20 value bytes, only 8 are present */
    struct buffer buf = alloc_buf_gc(128, &gc);
    assert_true(ctrl_msg_tlv_write_header(&buf, TLV_TYPE_PROBE_REQUEST, false, PROBE_REQUEST_LEN));
    assert_true(buf_write_u64(&buf, 0xdeadbeefULL));
    assert_false(probe_request_find(&buf, &out));

    /* same defect on a TLV that would be skipped: the scan must not walk past
     * the end of the payload looking for the next header */
    struct buffer buf2 = alloc_buf_gc(128, &gc);
    assert_true(ctrl_msg_tlv_write_header(&buf2, 0x7ff, false, 64));
    assert_true(buf_write_u32(&buf2, 0));
    assert_false(probe_request_find(&buf2, &out));

    gc_free(&gc);
}

/* Bytes left over after the last TLV that are too few for a header make the
 * message malformed, even when the wanted TLV was already found. */
void
test_probe_find_trailing_bytes(void **state)
{
    struct gc_arena gc = gc_new();
    struct probe_request out = { 0 };

    /* 1 to 3 bytes: less than a 4-byte TLV header */
    for (int trailing = 1; trailing < CTRL_MSG_TLV_HEADER_LEN; trailing++)
    {
        struct buffer buf = alloc_buf_gc(128, &gc);
        const struct probe_request in = { .request_id = 1, .timestamp = 1 };
        assert_true(probe_request_write(&buf, &in));
        for (int i = 0; i < trailing; i++)
        {
            assert_true(buf_write_u8(&buf, 0));
        }
        assert_false(probe_request_find(&buf, &out));
    }

    gc_free(&gc);
}

/* An unknown TLV marked optional after the wanted one is skipped, and the
 * wanted value is still the one returned. */
void
test_probe_find_skips_optional_after_wanted(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    const struct probe_request in = { .request_id = 1, .timestamp = 7 };
    assert_true(probe_request_write(&buf, &in));
    assert_true(ctrl_msg_tlv_write_header(&buf, 0x7ff, true, 4));
    assert_true(buf_write_u32(&buf, 0));

    struct probe_request out = { 0 };
    assert_true(probe_request_find(&buf, &out));
    assert_true(out.timestamp == 7);

    gc_free(&gc);
}

/* The wanted TLV may occur only once: a second one rejects the message. Repeats
 * of an unknown TLV marked optional are skipped like any other. */
void
test_probe_find_rejects_duplicate(void **state)
{
    struct gc_arena gc = gc_new();
    struct probe_request out = { 0 };
    const struct probe_request in = { .request_id = 1 };

    struct buffer buf = alloc_buf_gc(128, &gc);
    assert_true(probe_request_write(&buf, &in));
    assert_true(probe_request_write(&buf, &in));
    assert_false(probe_request_find(&buf, &out));

    buf = alloc_buf_gc(128, &gc);
    for (int i = 0; i < 2; i++)
    {
        assert_true(ctrl_msg_tlv_write_header(&buf, 0x7ff, true, 4));
        assert_true(buf_write_u32(&buf, 0));
    }
    assert_true(probe_request_write(&buf, &in));
    assert_true(probe_request_find(&buf, &out));

    gc_free(&gc);
}

/* An empty payload holds no TLV. */
void
test_probe_find_empty_payload(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(16, &gc);
    struct probe_request out = { 0 };

    assert_false(probe_request_find(&buf, &out));

    gc_free(&gc);
}

/* A payload of nothing but a probe request is found, fields and all. */
void
test_probe_request_find(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    const struct probe_request in = {
        .request_id = 0xdeadbeefcafef00dULL,
        .timestamp = 0x1122334455667788ULL,
        .flags = PROBE_REQUEST_FLAG_PROBE_ONLY,
    };
    assert_true(probe_request_write(&buf, &in));

    struct probe_request out = { 0 };
    assert_true(probe_request_find(&buf, &out));
    assert_true(out.request_id == in.request_id);
    assert_true(out.timestamp == in.timestamp);
    assert_int_equal(out.flags, in.flags);

    gc_free(&gc);
}

/* A TLV of another type that is marked optional is skipped, so the request is
 * still found behind one. */
void
test_probe_request_find_skips_unknown(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    assert_true(ctrl_msg_tlv_write_header(&buf, 0x7ff, true, 4));
    assert_true(buf_write_u32(&buf, 0xcafef00d));
    const struct probe_request in = { .timestamp = 42 };
    assert_true(probe_request_write(&buf, &in));

    struct probe_request out = { 0 };
    assert_true(probe_request_find(&buf, &out));
    assert_true(out.timestamp == 42);

    gc_free(&gc);
}

/* A TLV we do not know that is not marked optional carries something its
 * sender requires us to act on, so the message is rejected whether that TLV
 * comes before or after the request. */
void
test_probe_request_find_rejects_unknown_mandatory(void **state)
{
    struct gc_arena gc = gc_new();
    const struct probe_request in = { .timestamp = 42 };

    struct buffer before = alloc_buf_gc(128, &gc);
    assert_true(ctrl_msg_tlv_write_header(&before, 0x7ff, false, 4));
    assert_true(buf_write_u32(&before, 0xcafef00d));
    assert_true(probe_request_write(&before, &in));

    struct buffer after = alloc_buf_gc(128, &gc);
    assert_true(probe_request_write(&after, &in));
    assert_true(ctrl_msg_tlv_write_header(&after, 0x7ff, false, 4));
    assert_true(buf_write_u32(&after, 0xcafef00d));

    struct probe_request out = { 0 };
    assert_false(probe_request_find(&before, &out));
    assert_false(probe_request_find(&after, &out));

    gc_free(&gc);
}

/* A payload that holds no probe request at all. */
void
test_probe_request_find_missing(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    assert_true(ctrl_msg_tlv_write_header(&buf, 0x7ff, true, 4));
    assert_true(buf_write_u32(&buf, 0));

    struct probe_request out = { 0 };
    assert_false(probe_request_find(&buf, &out));

    gc_free(&gc);
}

/* A probe reply is not a probe request: a server handed one must not answer
 * it. The reply TLV is mandatory, so it rejects the message rather than
 * being skipped. */
void
test_probe_request_find_reply_tlv(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    const struct probe_reply in = { .request_id = 42 };
    assert_true(probe_reply_write(&buf, &in));

    struct probe_request out = { 0 };
    assert_false(probe_request_find(&buf, &out));

    gc_free(&gc);
}

/* The window is inclusive and symmetric: a client clock that is behind is
 * treated like one that is ahead. */
void
test_probe_timestamp_in_window(void **state)
{
    const uint64_t now_secs = 1000000;
    const uint64_t window = 30;

    assert_true(probe_timestamp_in_window(now_secs, now_secs, window));
    assert_true(probe_timestamp_in_window(now_secs - window, now_secs, window));
    assert_true(probe_timestamp_in_window(now_secs + window, now_secs, window));
    assert_false(probe_timestamp_in_window(now_secs - window - 1, now_secs, window));
    assert_false(probe_timestamp_in_window(now_secs + window + 1, now_secs, window));

    /* a timestamp of 0, and one near the end of the range, must not wrap into
     * the window */
    assert_false(probe_timestamp_in_window(0, now_secs, window));
    assert_false(probe_timestamp_in_window(UINT64_MAX, now_secs, window));
}

/* A well-formed request with a timestamp inside the window. */
void
test_probe_request_check_valid(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    const uint64_t now_secs = 1000000;
    const struct probe_request in = { .request_id = 1, .timestamp = now_secs };
    assert_true(probe_request_write(&buf, &in));

    struct probe_request req = { 0 };
    assert_int_equal(probe_request_check(&buf, now_secs, 30, &req), PROBE_OK);
    assert_true(req.request_id == 1);

    gc_free(&gc);
}

/* One whose timestamp is outside it is stale rather than invalid, and is
 * still handed back so that the caller can answer it if it decides to. */
void
test_probe_request_check_stale(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    const uint64_t now_secs = 1000000;
    const struct probe_request in = { .request_id = 7, .timestamp = now_secs - 1000 };
    assert_true(probe_request_write(&buf, &in));

    struct probe_request req = { 0 };
    assert_int_equal(probe_request_check(&buf, now_secs, 30, &req), PROBE_STALE);
    assert_true(req.request_id == 7);

    gc_free(&gc);
}

/* A payload with no request in it has nothing to answer. */
void
test_probe_request_check_no_request(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    assert_true(ctrl_msg_tlv_write_header(&buf, 0x7ff, true, 4));
    assert_true(buf_write_u32(&buf, 0));

    struct probe_request req;
    assert_int_equal(probe_request_check(&buf, 1000000, 30, &req), PROBE_INVALID);

    gc_free(&gc);
}

/* A payload of just a probe reply is found by the client scan, with all
 * fields surviving. */
void
test_probe_reply_find(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    const struct probe_reply in = {
        .request_id = 0xdeadbeefcafef00dULL,
        .priority = 5,
        .weight = 50,
        .max_latency_diff = 25,
        .connect_lifetime = 120,
        .flags = PROBE_REPLY_FLAG_RESEND_WKC,
    };
    assert_true(probe_reply_write(&buf, &in));

    struct probe_reply out = { 0 };
    assert_true(probe_reply_find(&buf, &out));
    assert_true(out.request_id == in.request_id);
    assert_int_equal(out.priority, in.priority);
    assert_int_equal(out.weight, in.weight);
    assert_int_equal(out.max_latency_diff, in.max_latency_diff);
    assert_int_equal(out.connect_lifetime, in.connect_lifetime);
    assert_int_equal(out.flags, in.flags);

    gc_free(&gc);
}

/* A TLV of another type that is marked optional is skipped, so the reply is
 * still found behind one. */
void
test_probe_reply_find_skips_unknown(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    assert_true(ctrl_msg_tlv_write_header(&buf, 0x7ff, true, 4));
    assert_true(buf_write_u32(&buf, 0xabad1dea));
    const struct probe_reply in = { .priority = 7 };
    assert_true(probe_reply_write(&buf, &in));

    struct probe_reply out = { 0 };
    assert_true(probe_reply_find(&buf, &out));
    assert_int_equal(out.priority, 7);

    gc_free(&gc);
}

/* As on the request side, a TLV we do not know that is not marked optional
 * rejects the message whether it comes before or after the reply. */
void
test_probe_reply_find_rejects_unknown_mandatory(void **state)
{
    struct gc_arena gc = gc_new();
    const struct probe_reply in = { .priority = 7 };

    struct buffer before = alloc_buf_gc(128, &gc);
    assert_true(ctrl_msg_tlv_write_header(&before, 0x7ff, false, 4));
    assert_true(buf_write_u32(&before, 0xabad1dea));
    assert_true(probe_reply_write(&before, &in));

    struct buffer after = alloc_buf_gc(128, &gc);
    assert_true(probe_reply_write(&after, &in));
    assert_true(ctrl_msg_tlv_write_header(&after, 0x7ff, false, 4));
    assert_true(buf_write_u32(&after, 0xabad1dea));

    struct probe_reply out = { 0 };
    assert_false(probe_reply_find(&before, &out));
    assert_false(probe_reply_find(&after, &out));

    gc_free(&gc);
}

/* A payload that holds no probe reply at all. */
void
test_probe_reply_find_missing(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    assert_true(ctrl_msg_tlv_write_header(&buf, 0x7ff, true, 4));
    assert_true(buf_write_u32(&buf, 0));

    struct probe_reply out = { 0 };
    assert_false(probe_reply_find(&buf, &out));

    gc_free(&gc);
}

/* A probe request is not a probe reply: a client handed one must not take it
 * for an answer. The request TLV is mandatory, so it rejects the message
 * rather than being skipped. */
void
test_probe_reply_find_request_tlv(void **state)
{
    struct gc_arena gc = gc_new();
    struct buffer buf = alloc_buf_gc(128, &gc);

    const struct probe_request in = { .request_id = 42 };
    assert_true(probe_request_write(&buf, &in));

    struct probe_reply out = { 0 };
    assert_false(probe_reply_find(&buf, &out));

    gc_free(&gc);
}

/* Deterministic RNG stubs for the weighted-selection ordering. rank_rng_zero
 * makes the weighted draw always pick the first remaining candidate, preserving
 * order; rank_rng_fixed returns a value we set to land in a chosen weight slice. */
static int64_t
rank_rng_zero(void)
{
    return 0;
}

static int64_t rank_rng_value;
static int64_t
rank_rng_fixed(void)
{
    return rank_rng_value;
}

/* Picking a weighted entry must not disturb the RTT order of the entries it
 * was picked ahead of: the selection is removed, not swapped. */
void
test_rank_weighted_keeps_rtt_order_of_rest(void **state)
{
    /* same priority, all in band; only the slowest advertises a weight, so it
     * is drawn first and the two weight-0 entries must follow in RTT order. */
    struct probe_result r[] = {
        { .index = 0, .responded = true, .rtt_ms = 20, .reply = { .priority = 10, .weight = 0 } },
        { .index = 1, .responded = true, .rtt_ms = 30, .reply = { .priority = 10, .weight = 0 } },
        { .index = 2, .responded = true, .rtt_ms = 40, .reply = { .priority = 10, .weight = 10 } },
    };

    rank_rng_value = 0;
    probe_rank_results(r, 3, 100, rank_rng_fixed);

    assert_int_equal(r[0].index, 2); /* the only weighted entry wins the draw */
    assert_int_equal(r[1].index, 0); /* 20 ms before 30 ms */
    assert_int_equal(r[2].index, 1);
}

static struct openvpn_sockaddr
sockaddr_v4(const char *ip, uint16_t port)
{
    struct openvpn_sockaddr a;
    CLEAR(a);
    a.addr.in4.sin_family = AF_INET;
    a.addr.in4.sin_port = htons(port);
    assert_int_equal(inet_pton(AF_INET, ip, &a.addr.in4.sin_addr), 1);
    return a;
}

static struct openvpn_sockaddr
sockaddr_v6(const char *ip, uint16_t port)
{
    struct openvpn_sockaddr a;
    CLEAR(a);
    a.addr.in6.sin6_family = AF_INET6;
    a.addr.in6.sin6_port = htons(port);
    assert_int_equal(inet_pton(AF_INET6, ip, &a.addr.in6.sin6_addr), 1);
    return a;
}

/* A reply counts only with the probe's request_id, from the address and port
 * the probe went to. */
void
test_probe_reply_answers(void **state)
{
    const struct probe_reply reply = { .request_id = 0x1122334455667788 };
    const struct openvpn_sockaddr dest = sockaddr_v4("192.0.2.1", 1194);

    struct openvpn_sockaddr from = dest;
    assert_true(probe_reply_answers(&reply, &from, 0x1122334455667788, &dest));
    assert_false(probe_reply_answers(&reply, &from, 0x1122334455667789, &dest));

    from = sockaddr_v4("192.0.2.1", 1195);
    assert_false(probe_reply_answers(&reply, &from, 0x1122334455667788, &dest));

    from = sockaddr_v4("192.0.2.2", 1194);
    assert_false(probe_reply_answers(&reply, &from, 0x1122334455667788, &dest));

    from = sockaddr_v6("::ffff:192.0.2.1", 1194);
    assert_false(probe_reply_answers(&reply, &from, 0x1122334455667788, &dest));
}

void
test_probe_reply_answers_v6(void **state)
{
    const struct probe_reply reply = { .request_id = 42 };
    const struct openvpn_sockaddr dest = sockaddr_v6("2001:db8::1", 1194);

    struct openvpn_sockaddr from = sockaddr_v6("2001:db8::1", 1194);
    assert_true(probe_reply_answers(&reply, &from, 42, &dest));

    from = sockaddr_v6("2001:db8::2", 1194);
    assert_false(probe_reply_answers(&reply, &from, 42, &dest));

    from = sockaddr_v6("2001:db8::1", 1195);
    assert_false(probe_reply_answers(&reply, &from, 42, &dest));
}

/* Responders rank ahead of non-responders regardless of index order. */
void
test_rank_responder_before_nonresponder(void **state)
{
    struct probe_result r[] = {
        { .index = 0, .responded = false },
        { .index = 1, .responded = true, .reply = { .priority = 100, .weight = 50 } },
    };
    probe_rank_results(r, 2, 10, rank_rng_zero);
    assert_int_equal(r[0].index, 1);
    assert_int_equal(r[1].index, 0);
}

/* Among responders, the lowest priority value wins (an absolute ordering). */
void
test_rank_by_priority(void **state)
{
    struct probe_result r[] = {
        { .index = 0, .responded = true, .reply = { .priority = 20, .weight = 50 } },
        { .index = 1, .responded = true, .reply = { .priority = 5, .weight = 50 } },
        { .index = 2, .responded = true, .reply = { .priority = 10, .weight = 50 } },
    };
    probe_rank_results(r, 3, 10, rank_rng_zero);
    assert_int_equal(r[0].index, 1); /* priority 5 */
    assert_int_equal(r[1].index, 2); /* priority 10 */
    assert_int_equal(r[2].index, 0); /* priority 20 */
}

/* Within a priority, only servers within the latency margin of the fastest are
 * candidates; a slower (out-of-band) server ranks behind a faster one no matter
 * how large its weight. */
void
test_rank_candidate_band(void **state)
{
    struct probe_result r[] = {
        { .index = 0,
          .responded = true,
          .rtt_ms = 100,
          .reply = { .priority = 10, .weight = 1000 } },
        { .index = 1, .responded = true, .rtt_ms = 20, .reply = { .priority = 10, .weight = 1 } },
    };
    /* margin 10ms: 20ms is fastest; 100ms is 80ms slower -> out of band */
    probe_rank_results(r, 2, 10, rank_rng_zero);
    assert_int_equal(r[0].index, 1); /* fast, in-band, despite tiny weight */
    assert_int_equal(r[1].index, 0); /* slow, out-of-band, despite huge weight */
}

/* The fastest remote's advertised max_latency_diff admits slower remotes into
 * the weighted draw. */
void
test_rank_advertised_margin(void **state)
{
    struct probe_result r[] = {
        { .index = 0,
          .responded = true,
          .rtt_ms = 20,
          .reply = { .priority = 10, .weight = 1, .max_latency_diff = 200 } },
        { .index = 1,
          .responded = true,
          .rtt_ms = 100,
          .reply = { .priority = 10, .weight = 1000 } },
    };
    /* Client did not set a margin (-1), so the fastest server's advertised
     * value applies: it says 200, so the 100ms server is a candidate 80ms
     * behind it; with weight 1000 (slice [1,1001)) a draw of 500 selects it
     * first. */
    rank_rng_value = 500;
    probe_rank_results(r, 2, -1, rank_rng_fixed);
    assert_int_equal(r[0].index, 1);
}

/* A client margin, even 0, overrides whatever the servers advertise. */
void
test_rank_client_margin_overrides_advertised(void **state)
{
    struct probe_result r[] = {
        { .index = 0,
          .responded = true,
          .rtt_ms = 20,
          .reply = { .priority = 10, .weight = 1, .max_latency_diff = 200 } },
        { .index = 1, .responded = true, .rtt_ms = 100, .reply = { .priority = 10, .weight = 1000 } },
    };
    /* With the fastest's advertised 200 ms the slow server would be a
     * candidate (see test_rank_advertised_margin); the client's 0 leaves only
     * the fastest. */
    rank_rng_value = 500;
    probe_rank_results(r, 2, 0, rank_rng_fixed);
    assert_int_equal(r[0].index, 0);
    assert_int_equal(r[1].index, 1);
}

/* A slower server's own margin does not admit it: with the fastest advertising
 * 0, the 100ms server is no candidate however wide its margin or heavy its
 * weight. */
void
test_rank_slower_servers_margin_has_no_effect(void **state)
{
    struct probe_result r[] = {
        { .index = 0, .responded = true, .rtt_ms = 20, .reply = { .priority = 10, .weight = 1 } },
        { .index = 1,
          .responded = true,
          .rtt_ms = 100,
          .reply = { .priority = 10, .weight = 1000, .max_latency_diff = 200 } },
    };
    rank_rng_value = 500;
    probe_rank_results(r, 2, -1, rank_rng_fixed);
    assert_int_equal(r[0].index, 0);
}

/* Among candidates, weight drives proportional selection: a draw is mapped to
 * the server whose cumulative weight slice it falls in. */
void
test_rank_weighted_selection(void **state)
{
    /* equal priority and RTT -> both in band; weights 30 and 70, sum 100:
     * index 0 owns [0,30), index 1 owns [30,100). */
    const struct probe_result base[] = {
        { .index = 0, .responded = true, .rtt_ms = 20, .reply = { .priority = 10, .weight = 30 } },
        { .index = 1, .responded = true, .rtt_ms = 20, .reply = { .priority = 10, .weight = 70 } },
    };
    struct probe_result r[2];

    memcpy(r, base, sizeof(base));
    rank_rng_value = 10; /* falls in index 0's slice */
    probe_rank_results(r, 2, 50, rank_rng_fixed);
    assert_int_equal(r[0].index, 0);

    memcpy(r, base, sizeof(base));
    rank_rng_value = 50; /* falls in index 1's slice */
    probe_rank_results(r, 2, 50, rank_rng_fixed);
    assert_int_equal(r[0].index, 1);
}

/* The fastest advertising 0 means "compare on latency alone": only remotes
 * tying it are candidates, so weight cannot float a slower one ahead of it.
 * When the fastest advertises a band, weight decides. */
void
test_rank_advertised_zero_margin(void **state)
{
    const struct probe_result base[] = {
        { .index = 0, .responded = true, .rtt_ms = 20, .reply = { .priority = 10, .weight = 1 } },
        { .index = 1, .responded = true, .rtt_ms = 40, .reply = { .priority = 10, .weight = 1000 } },
    };
    struct probe_result r[2];

    memcpy(r, base, sizeof(base));
    rank_rng_value = 500;
    probe_rank_results(r, 2, -1, rank_rng_fixed);
    assert_int_equal(r[0].index, 0); /* fastest advertises 0 -> it wins */

    memcpy(r, base, sizeof(base));
    r[0].reply.max_latency_diff = 50;
    rank_rng_value = 500;            /* falls in the weight-1000 slice [1,1001) */
    probe_rank_results(r, 2, -1, rank_rng_fixed);
    assert_int_equal(r[0].index, 1); /* 20ms behind but inside a 50ms band */
}

/* Targets tied at the fastest RTT are all candidates even at margin 0, so
 * weight still distributes load between them. */
void
test_rank_zero_margin_weights_ties(void **state)
{
    struct probe_result r[] = {
        { .index = 0,
          .responded = true,
          .rtt_ms = 20,
          .reply = { .priority = 10, .weight = 1, .max_latency_diff = 0 } },
        { .index = 1,
          .responded = true,
          .rtt_ms = 20,
          .reply = { .priority = 10, .weight = 1000, .max_latency_diff = 0 } },
    };
    rank_rng_value = 500; /* falls in the weight-1000 slice [1,1001) */
    probe_rank_results(r, 2, -1, rank_rng_fixed);
    assert_int_equal(r[0].index, 1);
}

/* A target exactly the fastest's advertised margin behind it is still a
 * candidate ("RTT minus the lowest RTT is less than or equal to the
 * max_latency_diff of the fastest remote"). */
void
test_rank_margin_boundary_is_inclusive(void **state)
{
    struct probe_result r[] = {
        { .index = 0,
          .responded = true,
          .rtt_ms = 20,
          .reply = { .priority = 10, .weight = 1, .max_latency_diff = 10 } },
        { .index = 1,
          .responded = true,
          .rtt_ms = 30,
          .reply = { .priority = 10, .weight = 1000 } },
    };
    rank_rng_value = 500;
    probe_rank_results(r, 2, -1, rank_rng_fixed);
    assert_int_equal(r[0].index, 1); /* exactly 10ms behind, in band, wins on weight */
}

/* When several remotes tie for the fastest, the smallest of their advertised
 * margins applies, whatever order they were configured in. */
void
test_rank_tied_fastest_smallest_margin(void **state)
{
    /* A and B answer at 20 ms advertising 50 and 0; C answers at 40 ms with a
     * weight that wins any draw it is in. With margin 0, C is no candidate. */
    const struct probe_result a = { .index = 0,
                                    .responded = true,
                                    .rtt_ms = 20,
                                    .reply = { .priority = 10, .max_latency_diff = 50 } };
    const struct probe_result b = { .index = 1,
                                    .responded = true,
                                    .rtt_ms = 20,
                                    .reply = { .priority = 10, .max_latency_diff = 0 } };
    const struct probe_result c = { .index = 2,
                                    .responded = true,
                                    .rtt_ms = 40,
                                    .reply = { .priority = 10, .weight = 1000 } };

    struct probe_result ab[] = { a, b, c };
    struct probe_result ba[] = { b, a, c }; /* B configured first */
    ba[0].index = 0;
    ba[1].index = 1;

    rank_rng_value = 500;
    probe_rank_results(ab, 3, -1, rank_rng_fixed);
    assert_int_equal(ab[2].index, 2);

    rank_rng_value = 500;
    probe_rank_results(ba, 3, -1, rank_rng_fixed);
    assert_int_equal(ba[2].index, 2);
}

/* Non-responders are placed last, keeping their original relative order. */
void
test_rank_nonresponders_last(void **state)
{
    struct probe_result r[] = {
        { .index = 0, .responded = false },
        { .index = 1, .responded = true, .rtt_ms = 20, .reply = { .priority = 10, .weight = 50 } },
        { .index = 2, .responded = false },
        { .index = 3, .responded = true, .rtt_ms = 20, .reply = { .priority = 10, .weight = 50 } },
    };
    probe_rank_results(r, 4, 10, rank_rng_zero);
    assert_int_equal(r[0].index, 1); /* responder (rng_zero keeps order) */
    assert_int_equal(r[1].index, 3); /* responder */
    assert_int_equal(r[2].index, 0); /* non-responder, original order kept */
    assert_int_equal(r[3].index, 2);
}
