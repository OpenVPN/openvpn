/*
 *  OpenVPN -- An application to securely tunnel IP networks
 *             over a single UDP port, with support for SSL/TLS-based
 *             session authentication and key exchange,
 *             packet encryption, packet authentication, and
 *             packet compression.
 *
 *  Copyright (C) 2021-2026 Arne Schwabe <arne@rfc2549.org>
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
#include <siphash.h>

#include "ssl_util.h"
#include "options_util.h"
#include "test_common.h"
#include "list.h"
#include "platform.h"
#include "mock_msg.h"
#include "crypto.h"
#include "sid_hash.h"
#ifdef _WIN32
#include "win32-util.h"
#endif
#include "test_schedule.h"

static void
test_compat_lzo_string(void **state)
{
    struct gc_arena gc = gc_new();

    const char *input =
        "V4,dev-type tun,link-mtu 1457,tun-mtu 1400,proto UDPv4,auth SHA1,keysize 128,key-method 2,tls-server";

    const char *output = options_string_compat_lzo(input, &gc);

    assert_string_equal(
        output,
        "V4,dev-type tun,link-mtu 1458,tun-mtu 1400,proto UDPv4,auth SHA1,keysize 128,key-method 2,tls-server,comp-lzo");

    /* This string is has a much too small link-mtu so we should fail on it" */
    input =
        "V4,dev-type tun,link-mtu 2,tun-mtu 1400,proto UDPv4,auth SHA1,keysize 128,key-method 2,tls-server";

    output = options_string_compat_lzo(input, &gc);

    assert_string_equal(input, output);

    /* not matching at all */
    input = "V4,dev-type tun";
    output = options_string_compat_lzo(input, &gc);

    assert_string_equal(input, output);


    input =
        "V4,dev-type tun,link-mtu 999,tun-mtu 1400,proto UDPv4,auth SHA1,keysize 128,key-method 2,tls-server";
    output = options_string_compat_lzo(input, &gc);

    /* 999 -> 1000, 3 to 4 chars */
    assert_string_equal(
        output,
        "V4,dev-type tun,link-mtu 1000,tun-mtu 1400,proto UDPv4,auth SHA1,keysize 128,key-method 2,tls-server,comp-lzo");

    gc_free(&gc);
}

static void
test_auth_fail_temp_no_flags(void **state)
{
    struct options o;

    const char *teststr = "TEMP:There are no flags here [really not]";

    const char *msg = parse_auth_failed_temp(&o, teststr + strlen("TEMP"));
    assert_string_equal(msg, "There are no flags here [really not]");
}

static void
test_auth_fail_temp_flags(void **state)
{
    struct options o;

    const char *teststr = "[backoff 42,advance no]";

    const char *msg = parse_auth_failed_temp(&o, teststr);
    assert_string_equal(msg, "");
    assert_int_equal(o.server_backoff_time, 42);
    assert_true(o.no_advance);
}

static void
test_auth_fail_temp_flags_msg(void **state)
{
    struct options o;

    const char *teststr = "[advance remote,backoff 77]:go round and round";

    const char *msg = parse_auth_failed_temp(&o, teststr);
    assert_string_equal(msg, "go round and round");
    assert_int_equal(o.server_backoff_time, 77);
}


struct word
{
    const char *word;
    int n;
};


static uint64_t
word_hash_function(const void *key, const uint8_t hash_key[HASH_KEY_LEN])
{
    const char *str = (const char *)key;
    const uint32_t len = (uint32_t)strlen(str);
    return siphash_hash_func((const uint8_t *)str, len, hash_key);
}

static bool
word_compare_function(const void *key1, const void *key2)
{
    return strcmp((const char *)key1, (const char *)key2) == 0;
}

static struct hash_element *
hash_lookup_by_value(struct hash *hash, const void *value)
{
    struct hash_iterator hi;
    struct hash_element *he;
    struct hash_element *ret = NULL;
    hash_iterator_init(hash, &hi);

    while ((he = hash_iterator_next(&hi)))
    {
        if (he->value == value)
        {
            ret = he;
        }
    }
    hash_iterator_free(&hi);
    return ret;
}

static void
test_list(void **state)
{
    /*
     * Test the hash code by implementing a simple
     * word frequency algorithm.
     */
    struct gc_arena gc = gc_new();
    struct hash *hash = hash_init(10000, word_hash_function, word_compare_function);
    struct hash *nhash = hash_init(256, word_hash_function, word_compare_function);

    printf("hash_init n_buckets=%u mask=0x%08x\n", hash->n_buckets, hash->mask);

    char wordfile[PATH_MAX] = { 0 };
    openvpn_test_get_srcdir_dir(wordfile, PATH_MAX, "/../../../COPYRIGHT.GPL");

    FILE *words = fopen(wordfile, "r");
    assert_non_null(words);

    int wordcount = 0;

    /* parse words from file */
    while (true)
    {
        char buf[256];
        char wordbuf[256];

        if (!fgets(buf, sizeof(buf), words))
        {
            break;
        }

        char c = 0;
        int bi = 0, wbi = 0;

        do
        {
            c = buf[bi++];
            if (isalnum(c) || c == '_')
            {
                assert_true(wbi < (int)sizeof(wordbuf));
                wordbuf[wbi++] = c;
            }
            else
            {
                if (wbi)
                {
                    wordcount++;

                    ASSERT(wbi < (int)sizeof(wordbuf));
                    wordbuf[wbi++] = '\0';

                    /* word is parsed from stdin */

                    /* does it already exist in table? */
                    struct word *w = (struct word *)hash_lookup(hash, wordbuf);

                    if (w)
                    {
                        assert_string_equal(w->word, wordbuf);
                        /* yes, increment count */
                        ++w->n;
                    }
                    else
                    {
                        /* no, make a new object */
                        ALLOC_OBJ_GC(w, struct word, &gc);
                        w->word = string_alloc(wordbuf, &gc);
                        w->n = 1;
                        assert_true(hash_add(hash, w->word, w, false));
                        assert_true(hash_add(nhash, w->word,
                                             (void *)((ptr_type)(random() & 0x0F) + 1), false));
                    }
                }
                wbi = 0;
            }
        } while (c);
    }

    assert_int_equal(wordcount, 2971);

    /* remove some words from the table */
    {
        assert_true(hash_remove(hash, "DEFECTIVE"));
        assert_false(hash_remove(hash, "false"));
    }

    /* output contents of hash table */
    {
        uint32_t inc = 0;
        int count = 0;

        for (uint32_t base = 0; base < hash_n_buckets(hash); base += inc)
        {
            struct hash_iterator hi;
            struct hash_element *he;
            inc = ((uint32_t)get_random() % 3) + 1;
            hash_iterator_init_range(hash, &hi, base, base + inc);

            while ((he = hash_iterator_next(&hi)))
            {
                struct word *w = (struct word *)he->value;
                /*printf("%6d '%s'\n", w->n, w->word); */
                ++count;
                /* check a few words to match prior results */
                if (!strcmp(w->word, "is"))
                {
                    assert_int_equal(w->n, 49);
                }
                else if (!strcmp(w->word, "redistribute"))
                {
                    assert_int_equal(w->n, 5);
                }
                else if (!strcmp(w->word, "circumstances"))
                {
                    assert_int_equal(w->n, 1);
                }
                else if (!strcmp(w->word, "so"))
                {
                    assert_int_equal(w->n, 8);
                }
                else if (!strcmp(w->word, "BECAUSE"))
                {
                    assert_int_equal(w->n, 1);
                }
            }

            hash_iterator_free(&hi);
        }
        assert_int_equal(count, hash_n_elements(hash));
    }

    /* test hash_remove_by_value function */
    {
        for (ptr_type i = 1; i <= 16; ++i)
        {
            const struct hash_element *item = hash_lookup_by_value(nhash, (void *)i);
            hash_remove_by_value(nhash, (void *)i);
            /* check item got removed if it was present before */
            if (item)
            {
                assert_null(hash_lookup_by_value(nhash, (void *)i));
            }
        }
    }

    hash_free(hash);
    hash_free(nhash);
    gc_free(&gc);
}

static void
test_atoi_variants(void **state)
{
    assert_true(valid_integer("1234", true));
    assert_true(valid_integer("1234", false));
    assert_true(valid_integer("0", false));
    assert_true(valid_integer("0", true));
    assert_true(valid_integer("-777", false));
    assert_false(valid_integer("-777", true));

    assert_false(valid_integer("-777foo", false));
    assert_false(valid_integer("-777foo", true));

    assert_false(valid_integer("foo777", true));
    assert_false(valid_integer("foo777", false));

    /* 2**31 + 5 , just outside of signed int range */
    assert_false(valid_integer("2147483653", true));
    assert_false(valid_integer("2147483653", false));
    assert_false(valid_integer("-2147483653", true));
    assert_false(valid_integer("-2147483653", false));


    msglvl_t msglevel = D_LOW;
    msglvl_t saved_log_level = mock_get_debug_level();
    mock_set_debug_level(D_LOW);

    /* check happy path */
    assert_int_equal(positive_atoi("1234", msglevel), 1234);
    assert_int_equal(positive_atoi("0", msglevel), 0);

    assert_int_equal(atoi_warn("1234", msglevel), 1234);
    assert_int_equal(atoi_warn("0", msglevel), 0);
    assert_int_equal(atoi_warn("-1194", msglevel), -1194);

    int parameter = 0;
    assert_true(atoi_constrained("1234", &parameter, "test", 0, INT_MAX, msglevel));
    assert_int_equal(parameter, 1234);
    assert_true(atoi_constrained("0", &parameter, "test", -1, 0, msglevel));
    assert_int_equal(parameter, 0);
    assert_true(atoi_constrained("-1194", &parameter, "test", INT_MIN, INT_MAX, msglevel));
    assert_int_equal(parameter, -1194);

    int64_t parameter64 = 0;
    assert_true(positive_atoll("1234", &parameter64, "test", msglevel));
    assert_int_equal(parameter64, 1234);
    assert_true(positive_atoll("0", &parameter64, "test", msglevel));
    assert_int_equal(parameter64, 0);
    assert_true(positive_atoll("2147483653", &parameter64, "test", msglevel));
    assert_int_equal(parameter64, 2147483653);
    /* overflow gets capped to LLONG_MAX */
    assert_true(positive_atoll("9223372036854775810", &parameter64, "test", msglevel));
    assert_int_equal(parameter64, 9223372036854775807);

    CLEAR(mock_msg_buf);
    assert_int_equal(positive_atoi("-1234", msglevel), 0);
    assert_string_equal(mock_msg_buf, "Cannot parse argument '-1234' as non-negative integer");

    /* 2**31 + 5 , just outside of signed int range */
    CLEAR(mock_msg_buf);
    assert_int_equal(positive_atoi("2147483653", msglevel), 0);
    assert_string_equal(mock_msg_buf, "Cannot parse argument '2147483653' as non-negative integer");

    CLEAR(mock_msg_buf);
    assert_int_equal(atoi_warn("2147483653", msglevel), 0);
    assert_string_equal(mock_msg_buf, "Cannot parse argument '2147483653' as integer");

    CLEAR(mock_msg_buf);
    parameter = -42;
    assert_false(atoi_constrained("2147483653", &parameter, "test", 0, INT_MAX, msglevel));
    assert_string_equal(mock_msg_buf, "test: Cannot parse '2147483653' as integer");
    assert_int_equal(parameter, -42);

    CLEAR(mock_msg_buf);
    assert_int_equal(positive_atoi("foo77", msglevel), 0);
    assert_string_equal(mock_msg_buf, "Cannot parse argument 'foo77' as non-negative integer");

    CLEAR(mock_msg_buf);
    assert_int_equal(positive_atoi("77foo", msglevel), 0);
    assert_string_equal(mock_msg_buf, "Cannot parse argument '77foo' as non-negative integer");

    CLEAR(mock_msg_buf);
    parameter = -42;
    assert_false(atoi_constrained("foo77", &parameter, "test", 0, INT_MAX, msglevel));
    assert_string_equal(mock_msg_buf, "test: Cannot parse 'foo77' as integer");
    assert_int_equal(parameter, -42);

    CLEAR(mock_msg_buf);
    parameter = -42;
    assert_false(atoi_constrained("77foo", &parameter, "test", 0, INT_MAX, msglevel));
    assert_string_equal(mock_msg_buf, "test: Cannot parse '77foo' as integer");
    assert_int_equal(parameter, -42);

    CLEAR(mock_msg_buf);
    assert_int_equal(atoi_warn("foo77", msglevel), 0);
    assert_string_equal(mock_msg_buf, "Cannot parse argument 'foo77' as integer");

    CLEAR(mock_msg_buf);
    assert_int_equal(atoi_warn("77foo", msglevel), 0);
    assert_string_equal(mock_msg_buf, "Cannot parse argument '77foo' as integer");

    /* special tests for _constrained */
    CLEAR(mock_msg_buf);
    parameter = -42;
    assert_false(atoi_constrained("77", &parameter, "test", 0, 76, msglevel));
    assert_string_equal(mock_msg_buf, "test: Must be an integer between 0 and 76, not 77");
    assert_int_equal(parameter, -42);

    CLEAR(mock_msg_buf);
    parameter = -42;
    assert_false(atoi_constrained("-77", &parameter, "test", -76, 76, msglevel));
    assert_string_equal(mock_msg_buf, "test: Must be an integer between -76 and 76, not -77");
    assert_int_equal(parameter, -42);

    CLEAR(mock_msg_buf);
    parameter = -42;
    assert_false(atoi_constrained("-77", &parameter, "test", 0, INT_MAX, msglevel));
    assert_string_equal(mock_msg_buf, "test: Must be an integer >= 0, not -77");
    assert_int_equal(parameter, -42);

    CLEAR(mock_msg_buf);
    parameter = -42;
    assert_false(atoi_constrained("0", &parameter, "test", 1, INT_MAX, msglevel));
    assert_string_equal(mock_msg_buf, "test: Must be an integer >= 1, not 0");
    assert_int_equal(parameter, -42);

    /* special tests for boolean_flag */
    assert_false(boolean_flag("0", "test", msglevel));
    assert_true(boolean_flag("1", "test", msglevel));

    CLEAR(mock_msg_buf);
    assert_false(boolean_flag("foo77", "test", msglevel));
    assert_string_equal(mock_msg_buf, "test: Cannot parse 'foo77' as integer");

    CLEAR(mock_msg_buf);
    assert_false(boolean_flag("-77", "test", msglevel));
    assert_string_equal(mock_msg_buf, "test: Must be an integer between 0 and 1, not -77");

    CLEAR(mock_msg_buf);
    assert_false(boolean_flag("77", "test", msglevel));
    assert_string_equal(mock_msg_buf, "test: Must be an integer between 0 and 1, not 77");

    mock_set_debug_level(saved_log_level);
}

#ifdef _WIN32
static void
test_win_path_in_dir(void **state)
{
    /* plugin/install dir without trailing separator */
    assert_true(win_path_in_dir(L"C:\\openvpn_plugins\\foo.dll", L"C:\\openvpn_plugins"));

    /* the bug being fixed: a sibling dir sharing the prefix must NOT match */
    assert_false(win_path_in_dir(L"C:\\openvpn_plugins_evil\\foo.dll", L"C:\\openvpn_plugins"));

    /* trusted dir with trailing separator */
    assert_true(win_path_in_dir(L"C:\\openvpn_plugins\\foo.dll", L"C:\\openvpn_plugins\\"));
    assert_false(win_path_in_dir(L"C:\\openvpn_plugins_evil\\foo.dll", L"C:\\openvpn_plugins\\"));

    /* forward slash separator in the candidate path is accepted */
    assert_true(win_path_in_dir(L"C:\\openvpn_plugins/foo.dll", L"C:\\openvpn_plugins"));

    /* comparison is case-insensitive */
    assert_true(win_path_in_dir(L"c:\\OPENVPN_PLUGINS\\foo.dll", L"C:\\openvpn_plugins"));

    /* the directory itself (no trailing component) is not "in" the directory */
    assert_false(win_path_in_dir(L"C:\\openvpn_plugins", L"C:\\openvpn_plugins"));

    /* nested subdirectories are still inside */
    assert_true(win_path_in_dir(L"C:\\openvpn_plugins\\sub\\foo.dll", L"C:\\openvpn_plugins"));

    /* an empty trusted dir never matches */
    assert_false(win_path_in_dir(L"C:\\openvpn_plugins\\foo.dll", L""));
}
#endif /* _WIN32 */


static void
test_sid_hash_list(void **state)
{
    struct gc_arena gc = gc_new();
    /* very simple tests to ensure the basic hash functions work */

    struct multi_context m = { 0 };
    m.sid_hash = hash_init(2048, session_id_hash_function, session_id_hash_equal);

    struct session_id sid1;
    struct session_id sid2;
    struct session_id sid3;

    struct multi_instance *m1, *m3;

    /* multi_hash_sid_remove will call gc_free on the gc of a mi and
     * free on the mi itself */
    ALLOC_OBJ_CLEAR(m1, struct multi_instance);
    ALLOC_OBJ_CLEAR(m3, struct multi_instance);

    m1->gc = gc_new();
    m3->gc = gc_new();

    session_id_random(&sid1);
    session_id_random(&sid2);
    session_id_random(&sid3);

    multi_hash_sid_add(&m, &sid1, m1);
    multi_hash_sid_add(&m, &sid3, m3);


    /* sid2 is not added and should not be returned */
    struct hash_element *he_sid = multi_hash_sid_lookup(&m, &sid2);
    assert_null(he_sid);

    he_sid = multi_hash_sid_lookup(&m, &sid1);
    assert_non_null(he_sid);
    assert_ptr_equal(he_sid->value, m1);

    /* Try removing elements, only that are in the map should return true */
    assert_true(multi_hash_sid_remove(&m, &sid1));
    assert_false(multi_hash_sid_remove(&m, &sid2));
    assert_false(multi_hash_sid_remove(&m, &sid1));

    /* should no longer find the element */
    he_sid = multi_hash_sid_lookup(&m, &sid1);
    assert_null(he_sid);

    /* this element should still be in the hash table */
    he_sid = multi_hash_sid_lookup(&m, &sid3);
    assert_ptr_equal(he_sid->value, m3);

    assert_true(multi_hash_sid_remove(&m, &sid3));

    hash_free(m.sid_hash);
    gc_free(&gc);
}

#ifndef _WIN32
/** Execute a program in a child process, return its exit code or 128 + errno */
static int
execute_in_child(bool deny_exec)
{
    const pid_t pid = fork();
    if (pid == 0)
    {
        if (deny_exec && !platform_deny_exec())
        {
            _exit(EXIT_FAILURE);
        }
        execl("/bin/sh", "sh", "-c", "exit 0", (char *)NULL);
        _exit(128 + errno);
    }

    int status;
    assert_int_equal(waitpid(pid, &status, 0), pid);
    assert_true(WIFEXITED(status));
    return WEXITSTATUS(status);
}

static void
test_platform_deny_exec(void **state)
{
    assert_int_equal(execute_in_child(false), 0);

    const int ret = execute_in_child(true);
    if (ret == EXIT_FAILURE)
    {
        /* not supported by the platform or the running kernel */
        skip();
    }
    assert_int_equal(ret, 128 + EACCES);

    /* only the child process was restricted */
    assert_int_equal(execute_in_child(false), 0);
}
#endif

const struct CMUnitTest misc_tests[] = {
#ifdef _WIN32
    cmocka_unit_test(test_win_path_in_dir),
#else
    cmocka_unit_test(test_platform_deny_exec),
#endif
    cmocka_unit_test(test_compat_lzo_string),
    cmocka_unit_test(test_auth_fail_temp_no_flags),
    cmocka_unit_test(test_auth_fail_temp_flags),
    cmocka_unit_test(test_auth_fail_temp_flags_msg),
    cmocka_unit_test(test_list),
    cmocka_unit_test(test_atoi_variants),
    cmocka_unit_test(schedule_test),
    cmocka_unit_test(test_sid_hash_list)
};

int
main(void)
{
    openvpn_unit_test_setup();
    return cmocka_run_group_tests(misc_tests, NULL, NULL);
}
