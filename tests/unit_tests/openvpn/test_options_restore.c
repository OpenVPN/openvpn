/*
 *  OpenVPN -- An application to securely tunnel IP networks
 *             over a single UDP port, with support for SSL/TLS-based
 *             session authentication and key exchange,
 *             packet encryption, packet authentication, and
 *             packet compression.
 *
 *  Copyright (C) 2025-2026 OpenVPN Inc <sales@openvpn.net>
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

#include "options.h"
#include "test_common.h"
#include "mock_msg.h"

#include "push.h"

/* None of the contexts in these tests has a server push list. */
void
clone_push_list(struct options *o)
{
    assert_null(o->push_list.head);
}

static void
test_restore_empty(void **state)
{
    struct options o = { 0 };
    pre_connect_save(&o);
    const struct gc_entry *saved = o.gc.list;
    for (int i = 0; i < 32; ++i)
    {
        pre_connect_restore(&o);
        assert_null(o.routes);
        assert_null(o.routes_ipv6);
        assert_null(o.client_nat);
        assert_false(gc_defined(&o.pull_gc));
        assert_false(gc_defined(&o.dns_options.gc));
        rol_check_alloc(&o);
        rol6_check_alloc(&o);
        cnol_check_alloc(&o);
        assert_ptr_equal(o.routes->gc, &o.pull_gc);
        assert_ptr_equal(o.routes_ipv6->gc, &o.pull_gc);
        o.client_nat->n = 1;
        ALLOC_OBJ_CLEAR_GC(o.dns_options.servers, struct dns_server, &o.dns_options.gc);
        assert_ptr_equal(o.gc.list, saved);
    }
    options_gc_free(&o);
}

static void
test_restore_lists(void **state)
{
    struct options o = { 0 };
    rol_check_alloc(&o);
    rol6_check_alloc(&o);
    cnol_check_alloc(&o);
    assert_ptr_equal(o.routes->gc, &o.gc);
    assert_ptr_equal(o.routes_ipv6->gc, &o.gc);
    o.routes->flags = RG_DEF1;
    o.routes_ipv6->flags = RG_LOCAL;
    ALLOC_OBJ_CLEAR_GC(o.routes->routes, struct route_option, &o.gc);
    ALLOC_OBJ_CLEAR_GC(o.routes_ipv6->routes_ipv6, struct route_ipv6_option, &o.gc);
    o.client_nat->n = 1;
    o.client_nat->entries[0].type = CN_DNAT;
    o.foreign_option_index = 4;
    o.ping_send_timeout = 30;
    pre_connect_save(&o);
    const struct options_pre_connect *pp = o.pre_connect;
    /* Already independent before the first restore. */
    o.routes->flags = 0;
    o.routes_ipv6->flags = 0;
    o.client_nat->n = 0;

    for (int i = 0; i < 3; ++i)
    {
        pre_connect_restore(&o);
        assert_ptr_not_equal(o.routes, pp->routes);
        assert_ptr_not_equal(o.routes_ipv6, pp->routes_ipv6);
        assert_ptr_not_equal(o.client_nat, pp->client_nat);
        assert_ptr_equal(o.routes->routes, pp->routes->routes);
        assert_ptr_equal(o.routes_ipv6->routes_ipv6, pp->routes_ipv6->routes_ipv6);
        assert_ptr_equal(o.routes->gc, &o.pull_gc);
        assert_ptr_equal(o.routes_ipv6->gc, &o.pull_gc);
        assert_int_equal(o.routes->flags, RG_DEF1);
        assert_int_equal(o.routes_ipv6->flags, RG_LOCAL);
        assert_int_equal(o.client_nat->n, 1);
        assert_int_equal(o.client_nat->entries[0].type, CN_DNAT);
        assert_int_equal(o.foreign_option_index, 4);
        assert_int_equal(o.ping_send_timeout, 30);
        assert_int_equal(o.push_continuation, 0);
        assert_int_equal(o.push_update_options_found, 0);

        o.routes->routes = NULL;
        o.routes_ipv6->routes_ipv6 = NULL;
        o.routes->flags = 0;
        o.routes_ipv6->flags = 0;
        o.client_nat->entries[0].type = CN_SNAT;
        o.client_nat->n++;
        o.foreign_option_index++;
        o.ping_send_timeout = 0;
        o.push_continuation = 2;
        o.push_update_options_found = OPT_P_U_ROUTE;
    }
    options_gc_free(&o);
}

static void
test_restore_dns(void **state)
{
    struct options o = { 0 };
    struct dns_options *dns = &o.dns_options;
    ALLOC_OBJ_CLEAR_GC(dns->servers_prepull, struct dns_server, &dns->gc);
    ALLOC_OBJ_CLEAR_GC(dns->servers_prepull->domains, struct dns_domain, &dns->gc);
    ALLOC_OBJ_CLEAR_GC(dns->servers, struct dns_server, &dns->gc);
    ALLOC_OBJ_CLEAR_GC(dns->search_domains, struct dns_domain, &dns->gc);
    dns->servers_prepull->domains->name = string_alloc("example.org", &o.gc);
    dns->servers->priority = 7;
    dns->from_dhcp.dns_len = 1;
    pre_connect_save(&o);
    const struct dns_options *saved = &o.pre_connect->dns_options;
    for (int i = 0; i < 3; ++i)
    {
        pre_connect_restore(&o);
        assert_true(gc_defined(&o.pull_gc));
        assert_false(gc_defined(&dns->gc));
        assert_ptr_not_equal(dns->servers, saved->servers);
        assert_ptr_not_equal(dns->servers_prepull, saved->servers_prepull);
        assert_ptr_not_equal(dns->servers_prepull->domains, saved->servers_prepull->domains);
        assert_ptr_not_equal(dns->search_domains, saved->search_domains);
        assert_int_equal(dns->servers->priority, 7);
        assert_string_equal(dns->servers_prepull->domains->name, "example.org");
        assert_int_equal(dns->from_dhcp.dns_len, 1);
        dns->servers->priority++;
        dns->servers_prepull->domains = NULL;
        dns->from_dhcp.dns_len = 0;

        rol_check_alloc(&o);
        o.routes->flags = RG_DEF1;
        ALLOC_OBJ_CLEAR_GC(dns->servers->next, struct dns_server, &dns->gc);
        gc_free(&dns->gc);
        CLEAR(*dns);
        assert_int_equal(o.routes->flags, RG_DEF1);
    }
    options_gc_free(&o);
}

static void
test_detach(void **state)
{
    struct options parent = { 0 };
    rol6_check_alloc(&parent);
    pre_connect_save(&parent);
    pre_connect_restore(&parent);
    parent.routes_ipv6->flags = RG_LOCAL;
    ALLOC_OBJ_CLEAR_GC(parent.dns_options.servers, struct dns_server, &parent.dns_options.gc);
    parent.dns_options.servers->priority = 10;

    struct options child = parent;
    options_detach(&child);
    assert_null(child.routes_ipv6);
    assert_ptr_equal(child.pre_connect, parent.pre_connect);
    assert_false(gc_defined(&child.gc));
    assert_false(gc_defined(&child.pull_gc));
    assert_false(gc_defined(&child.dns_options.gc));
    pre_connect_restore(&child);
    assert_ptr_equal(child.routes_ipv6->gc, &child.pull_gc);
    assert_int_equal(child.routes_ipv6->flags, 0);
    options_gc_free(&child);

    /* A top-level clone can be destroyed without ever calling restore. */
    child = parent;
    options_detach(&child);
    options_gc_free(&child);
    assert_int_equal(parent.routes_ipv6->flags, RG_LOCAL);
    assert_int_equal(parent.dns_options.servers->priority, 10);
    pre_connect_restore(&parent);
    assert_int_equal(parent.routes_ipv6->flags, 0);
    options_gc_free(&parent);
}

static void
test_no_snapshot(void **state)
{
    struct options o = { 0 };
    o.push_continuation = 2;
    o.push_option_types_found = OPT_P_ROUTE;
    o.foreign_option_index = 4;
    pre_connect_restore(&o);
    assert_int_equal(o.push_continuation, 0);
    assert_int_equal(o.push_option_types_found, 0);
    assert_int_equal(o.foreign_option_index, 4);
    options_gc_free(&o);
}

int
main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_restore_empty),
        cmocka_unit_test(test_restore_lists),
        cmocka_unit_test(test_restore_dns),
        cmocka_unit_test(test_detach),
        cmocka_unit_test(test_no_snapshot),
    };
    return cmocka_run_group_tests_name("options_restore", tests, NULL, NULL);
}
