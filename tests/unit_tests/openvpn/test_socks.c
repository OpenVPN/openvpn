/*
 *  OpenVPN -- An application to securely tunnel IP networks
 *             over a single UDP port, with support for SSL/TLS-based
 *             session authentication and key exchange,
 *             packet encryption, packet authentication, and
 *             packet compression.
 *
 *  Copyright (C) 2026 phenomenon0 <jethro.adeniran@gmail.com>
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

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <setjmp.h>
#include <cmocka.h>

#include "test_common.h"
#include "mock_msg.h"

#include "socks.c"

struct mock_socks_io
{
    uint8_t sent[4][520];
    size_t sent_len[4];
    size_t send_count;
    const uint8_t *recv_buf;
    size_t recv_len;
    size_t recv_pos;
    const char *username;
    const char *password;
};

static struct mock_socks_io mock_io;

static void
reset_mock_io(const uint8_t *recv_buf, size_t recv_len, const char *username, const char *password)
{
    CLEAR(mock_io);
    mock_io.recv_buf = recv_buf;
    mock_io.recv_len = recv_len;
    mock_io.username = username;
    mock_io.password = password;
}

int
get_server_poll_remaining_time(const struct event_timeout *server_poll_timeout)
{
    return 10;
}

bool
proxy_send(socket_descriptor_t sd, const void *buf, size_t buf_len)
{
    assert_true(mock_io.send_count < 4);
    assert_true(buf_len <= sizeof(mock_io.sent[0]));
    memcpy(mock_io.sent[mock_io.send_count], buf, buf_len);
    mock_io.sent_len[mock_io.send_count] = buf_len;
    mock_io.send_count++;
    return true;
}

bool
proxy_recv_char(uint8_t *c, const char *name, socket_descriptor_t sd, struct timeval *timeout,
                volatile int *signal_received)
{
    if (mock_io.recv_pos >= mock_io.recv_len)
    {
        return false;
    }
    *c = mock_io.recv_buf[mock_io.recv_pos++];
    return true;
}

bool
get_user_pass_cr(struct user_pass *up, const char *auth_file, const char *prefix,
                 const unsigned int flags, const char *auth_challenge)
{
    strlcpy(up->username, mock_io.username, sizeof(up->username));
    strlcpy(up->password, mock_io.password, sizeof(up->password));
    return true;
}

const char *
print_sockaddr_ex(const struct sockaddr *addr, const char *separator, const unsigned int flags,
                  struct gc_arena *gc)
{
    return "0.0.0.0:0";
}

void
register_signal(struct signal_info *si, int sig, const char *text)
{
    si->signal_received = sig;
    si->signal_text = text;
}

static void
test_socks_connect_overlong_host(void **state)
{
    static const uint8_t reply[] = {
        0x05,
        0x00, /* handshake: no auth */
        0x05,
        0x00,
        0x00,
        0x01, /* reply: succeeded, IPv4 */
        127,
        0,
        0,
        1,
        0x04,
        0xaa, /* BND.ADDR + BND.PORT */
    };
    struct socks_proxy_info p;
    struct event_timeout et;
    struct signal_info sig_info;
    char host[301];

    CLEAR(p);
    CLEAR(et);

    /* 256-byte host exceeds RFC 1928 1-octet domain length (max 255) */
    memset(host, 'a', 256);
    host[256] = '\0';
    CLEAR(sig_info);
    reset_mock_io(reply, sizeof(reply), "", "");
    establish_socks_proxy_passthru(&p, 0, host, "1194", &et, &sig_info);
    assert_int_equal(sig_info.signal_received, SIGUSR1);
    assert_int_equal(mock_io.send_count, 0); /* rejected before handshake */

    /* 300-byte host must also be rejected instead of truncating buf[4] */
    memset(host, 'b', 300);
    host[300] = '\0';
    CLEAR(sig_info);
    reset_mock_io(reply, sizeof(reply), "", "");
    establish_socks_proxy_passthru(&p, 0, host, "1194", &et, &sig_info);
    assert_int_equal(sig_info.signal_received, SIGUSR1);
    assert_int_equal(mock_io.send_count, 0);

    /* Empty host must also be rejected */
    CLEAR(sig_info);
    reset_mock_io(reply, sizeof(reply), "", "");
    establish_socks_proxy_passthru(&p, 0, "", "1194", &et, &sig_info);
    assert_int_equal(sig_info.signal_received, SIGUSR1);
    assert_int_equal(mock_io.send_count, 0);
}

static void
test_socks_connect_max_valid_host(void **state)
{
    static const uint8_t reply[] = {
        0x05,
        0x00, /* handshake: no auth */
        0x05,
        0x00,
        0x00,
        0x01, /* reply: succeeded, IPv4 */
        127,
        0,
        0,
        1,
        0x04,
        0xaa, /* BND.ADDR + BND.PORT */
    };
    struct socks_proxy_info p;
    struct event_timeout et;
    struct signal_info sig_info;
    char host[256];

    CLEAR(p);
    CLEAR(et);
    CLEAR(sig_info);
    memset(host, 'x', 255);
    host[255] = '\0';

    reset_mock_io(reply, sizeof(reply), "", "");
    establish_socks_proxy_passthru(&p, 0, host, "1194", &et, &sig_info);
    assert_int_equal(sig_info.signal_received, 0);
    assert_int_equal(mock_io.send_count, 2);
    assert_int_equal(mock_io.sent_len[1], 5 + 255 + 2);
    assert_int_equal(mock_io.sent[1][0], 0x05);
    assert_int_equal(mock_io.sent[1][1], 0x01);
    assert_int_equal(mock_io.sent[1][2], 0x00);
    assert_int_equal(mock_io.sent[1][3], 0x03);
    assert_int_equal(mock_io.sent[1][4], 255);
    assert_memory_equal(mock_io.sent[1] + 5, host, 255);
    assert_int_equal(mock_io.sent[1][5 + 255], 0x04);
    assert_int_equal(mock_io.sent[1][5 + 255 + 1], 0xaa);
}

static void
test_socks_auth_wire_framing(void **state)
{
    static const uint8_t auth_ok[] = { 0x05, 0x00 };
    struct socks_proxy_info p;
    struct event_timeout et;
    volatile int sig = 0;

    CLEAR(p);
    CLEAR(et);
    strlcpy(p.authfile, "stdin", sizeof(p.authfile));

    /* Empty password: must still transmit PLEN = 0x00 byte */
    reset_mock_io(auth_ok, sizeof(auth_ok), "alice", "");
    assert_true(socks_username_password_auth(&p, 0, &et, &sig));
    assert_int_equal(mock_io.send_count, 1);
    static const uint8_t expect_empty_pw[] = { 0x01, 0x05, 'a', 'l', 'i', 'c', 'e', 0x00 };
    assert_int_equal(mock_io.sent_len[0], sizeof(expect_empty_pw));
    assert_memory_equal(mock_io.sent[0], expect_empty_pw, sizeof(expect_empty_pw));

    /* Empty username: must not truncate at ULEN = 0x00 */
    reset_mock_io(auth_ok, sizeof(auth_ok), "", "pw");
    assert_true(socks_username_password_auth(&p, 0, &et, &sig));
    assert_int_equal(mock_io.send_count, 1);
    static const uint8_t expect_empty_user[] = { 0x01, 0x00, 0x02, 'p', 'w' };
    assert_int_equal(mock_io.sent_len[0], sizeof(expect_empty_user));
    assert_memory_equal(mock_io.sent[0], expect_empty_user, sizeof(expect_empty_user));

    /* Normal non-empty credentials */
    reset_mock_io(auth_ok, sizeof(auth_ok), "alice", "secret");
    assert_true(socks_username_password_auth(&p, 0, &et, &sig));
    assert_int_equal(mock_io.send_count, 1);
    static const uint8_t expect_normal[] = {
        0x01,
        0x05,
        'a',
        'l',
        'i',
        'c',
        'e',
        0x06,
        's',
        'e',
        'c',
        'r',
        'e',
        't',
    };
    assert_int_equal(mock_io.sent_len[0], sizeof(expect_normal));
    assert_memory_equal(mock_io.sent[0], expect_normal, sizeof(expect_normal));
}

const struct CMUnitTest socks_tests[] = {
    cmocka_unit_test(test_socks_connect_overlong_host),
    cmocka_unit_test(test_socks_connect_max_valid_host),
    cmocka_unit_test(test_socks_auth_wire_framing),
};

int
main(void)
{
    return cmocka_run_group_tests(socks_tests, NULL, NULL);
}
