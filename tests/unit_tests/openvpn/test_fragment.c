/*
 *  OpenVPN -- An application to securely tunnel IP networks
 *             over a single UDP port, with support for SSL/TLS-based
 *             session authentication and key exchange,
 *             packet encryption, packet authentication, and
 *             packet compression.
 *
 *  Copyright (C) 2025 OpenVPN Inc. <sales@openvpn.com>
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

#include <setjmp.h>
#include <cmocka.h>

#include "buffer.h"
#include "fragment.h"
#include "test_common.h"

#define FRAG_SIZE 64
#define MARKER    'S'
#define HEADROOM  64

static struct frame frame;

static int
setup(void **state)
{
    CLEAR(frame);
    frame.buf.headroom = HEADROOM;
    frame.buf.payload_size = 2048;
    frame.buf.tailroom = HEADROOM;
    frame.max_fragment_size = FRAG_SIZE;

    struct fragment_master *f = fragment_init(&frame);
    fragment_frame_init(f, &frame);

    /* fill the reassembly buffers with a marker, so that anything the
     * reassembled datagram picks up from them can be recognised */
    for (int i = 0; i < N_FRAG_BUF; ++i)
    {
        struct buffer *b = &f->incoming.fragments[i].buf;
        memset(b->data, MARKER, (size_t)b->capacity);
    }

    *state = f;
    return 0;
}

static int
teardown(void **state)
{
    fragment_free((struct fragment_master *)*state);
    return 0;
}

/* Hand one fragment to fragment_incoming() and return the length of the
 * datagram it reassembled, zero if the datagram is not complete or was
 * rejected. The reassembled bytes are copied to out when it is not NULL. */
static int
feed(struct fragment_master *f, int frag_type, int frag_id, int payload_len, char fill,
     uint8_t *out)
{
    uint8_t packet[2048];
    struct buffer buf;

    CLEAR(buf);
    buf.data = packet;
    buf.capacity = (int)sizeof(packet);
    buf.offset = HEADROOM;

    fragment_header_type flags = (fragment_header_type)frag_type << FRAG_TYPE_SHIFT;
    flags |= (fragment_header_type)frag_id << FRAG_ID_SHIFT;
    if (frag_type == FRAG_YES_LAST)
    {
        flags |= (fragment_header_type)(FRAG_SIZE >> FRAG_SIZE_ROUND_SHIFT) << FRAG_SIZE_SHIFT;
    }
    flags = hton_fragment_header_type(flags);
    assert_true(buf_write(&buf, &flags, sizeof(flags)));

    uint8_t *payload = BEND(&buf);
    assert_true(buf_inc_len(&buf, payload_len));
    memset(payload, fill, (size_t)payload_len);

    fragment_incoming(f, &buf, &frame);

    if (out && buf.len > 0)
    {
        memcpy(out, BPTR(&buf), (size_t)buf.len);
    }
    return buf.len;
}

/* The common case: three fragments, in the order they were sent. */
static void
test_fragment_reassemble(void **state)
{
    struct fragment_master *f = *state;
    uint8_t out[2 * FRAG_SIZE + 30];

    assert_int_equal(feed(f, FRAG_YES_NOTLAST, 0, FRAG_SIZE, 'A', NULL), 0);
    assert_int_equal(feed(f, FRAG_YES_NOTLAST, 1, FRAG_SIZE, 'B', NULL), 0);
    assert_int_equal(feed(f, FRAG_YES_LAST, 2, 30, 'C', out), (int)sizeof(out));

    for (int i = 0; i < (int)sizeof(out); ++i)
    {
        assert_int_equal(out[i], i < FRAG_SIZE ? 'A' : (i < 2 * FRAG_SIZE ? 'B' : 'C'));
    }
}

/* The same datagram, reordered by the network, with the last fragment first. */
static void
test_fragment_reassemble_reordered(void **state)
{
    struct fragment_master *f = *state;
    uint8_t out[2 * FRAG_SIZE + 30];

    assert_int_equal(feed(f, FRAG_YES_LAST, 2, 30, 'C', NULL), 0);
    assert_int_equal(feed(f, FRAG_YES_NOTLAST, 1, FRAG_SIZE, 'B', NULL), 0);
    assert_int_equal(feed(f, FRAG_YES_NOTLAST, 0, FRAG_SIZE, 'A', out), (int)sizeof(out));

    for (int i = 0; i < (int)sizeof(out); ++i)
    {
        assert_int_equal(out[i], i < FRAG_SIZE ? 'A' : (i < 2 * FRAG_SIZE ? 'B' : 'C'));
    }
}

/* A fragment duplicated by the network must not change the result. */
static void
test_fragment_reassemble_duplicate(void **state)
{
    struct fragment_master *f = *state;

    assert_int_equal(feed(f, FRAG_YES_NOTLAST, 0, FRAG_SIZE, 'A', NULL), 0);
    assert_int_equal(feed(f, FRAG_YES_NOTLAST, 0, FRAG_SIZE, 'A', NULL), 0);
    assert_int_equal(feed(f, FRAG_YES_LAST, 1, 30, 'B', NULL), FRAG_SIZE + 30);
}

/* Two last fragments claim two different datagram ends, so the bytes between
 * them are never written and the datagram must be dropped instead of being
 * padded out with whatever the reassembly buffer held before. */
static void
test_fragment_two_last_fragments(void **state)
{
    struct fragment_master *f = *state;

    assert_int_equal(feed(f, FRAG_YES_LAST, 1, 4, 'A', NULL), 0);
    assert_int_equal(feed(f, FRAG_YES_LAST, 0, 4, 'B', NULL), 0);
}

/* Same, with the fragment ids the other way round, so that the fragments the
 * last fragment declares missing arrive afterwards. */
static void
test_fragment_two_last_fragments_reordered(void **state)
{
    struct fragment_master *f = *state;

    assert_int_equal(feed(f, FRAG_YES_LAST, 2, 4, 'A', NULL), 0);
    assert_int_equal(feed(f, FRAG_YES_LAST, 5, 4, 'B', NULL), 0);
    assert_int_equal(feed(f, FRAG_YES_NOTLAST, 0, FRAG_SIZE, 'C', NULL), 0);
    assert_int_equal(feed(f, FRAG_YES_NOTLAST, 1, FRAG_SIZE, 'D', NULL), 0);
}

/* A fragment behind the last fragment of the datagram does not exist. */
static void
test_fragment_beyond_last_fragment(void **state)
{
    struct fragment_master *f = *state;

    assert_int_equal(feed(f, FRAG_YES_NOTLAST, 1, FRAG_SIZE, 'A', NULL), 0);
    assert_int_equal(feed(f, FRAG_YES_LAST, 0, 4, 'B', NULL), 0);
}

int
main(void)
{
    openvpn_unit_test_setup();

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_fragment_reassemble, setup, teardown),
        cmocka_unit_test_setup_teardown(test_fragment_reassemble_reordered, setup, teardown),
        cmocka_unit_test_setup_teardown(test_fragment_reassemble_duplicate, setup, teardown),
        cmocka_unit_test_setup_teardown(test_fragment_two_last_fragments, setup, teardown),
        cmocka_unit_test_setup_teardown(test_fragment_two_last_fragments_reordered, setup,
                                        teardown),
        cmocka_unit_test_setup_teardown(test_fragment_beyond_last_fragment, setup, teardown),
    };

    return cmocka_run_group_tests_name("fragment", tests, NULL, NULL);
}
