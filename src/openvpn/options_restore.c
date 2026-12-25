/*
 *  OpenVPN -- An application to securely tunnel IP networks
 *             over a single UDP port, with support for SSL/TLS-based
 *             session authentication and key exchange,
 *             packet encryption, packet authentication, and
 *             packet compression.
 *
 *  Copyright (C) 2022-2026 OpenVPN Inc <sales@openvpn.net>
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

#include "options.h"
#include "push.h"

/*
 * After the configuration is saved, even the first route in an initially
 * empty list belongs to this connection, not to the saved options.
 */
static struct gc_arena *
list_gc(struct options *o)
{
    return o->pre_connect ? &o->pull_gc : &o->gc;
}

void
rol_check_alloc(struct options *o)
{
    if (!o->routes)
    {
        struct gc_arena *gc = list_gc(o);
        ALLOC_OBJ_CLEAR_GC(o->routes, struct route_option_list, gc);
        o->routes->gc = gc;
    }
}

void
rol6_check_alloc(struct options *o)
{
    if (!o->routes_ipv6)
    {
        struct gc_arena *gc = list_gc(o);
        ALLOC_OBJ_CLEAR_GC(o->routes_ipv6, struct route_ipv6_option_list, gc);
        o->routes_ipv6->gc = gc;
    }
}

void
cnol_check_alloc(struct options *o)
{
    if (!o->client_nat)
    {
        ALLOC_OBJ_CLEAR_GC(o->client_nat, struct client_nat_option_list, list_gc(o));
    }
}

void
options_detach(struct options *o)
{
    /* A shallow copy borrows the immutable snapshot, but must never
     * reset or release its parent's allocations. */
    gc_detach(&o->gc);
    gc_detach(&o->pull_gc);
    gc_detach(&o->dns_options.gc);
    o->routes = NULL;
    o->routes_ipv6 = NULL;
    o->client_nat = NULL;
    clone_push_list(o);
}

static struct route_option_list *
clone_route_option_list(const struct route_option_list *src, struct gc_arena *gc)
{
    if (!src)
    {
        return NULL;
    }
    struct route_option_list *list;
    ALLOC_OBJ_GC(list, struct route_option_list, gc);
    *list = *src;
    list->gc = gc;
    return list;
}

static struct route_ipv6_option_list *
clone_route_ipv6_option_list(const struct route_ipv6_option_list *src, struct gc_arena *gc)
{
    if (!src)
    {
        return NULL;
    }
    struct route_ipv6_option_list *list;
    ALLOC_OBJ_GC(list, struct route_ipv6_option_list, gc);
    *list = *src;
    list->gc = gc;
    return list;
}

static struct client_nat_option_list *
clone_client_nat_option_list(const struct client_nat_option_list *src, struct gc_arena *gc)
{
    if (!src)
    {
        return NULL;
    }
    struct client_nat_option_list *list;
    ALLOC_OBJ_GC(list, struct client_nat_option_list, gc);
    *list = *src;
    return list;
}

static struct dns_domain *
clone_dns_domains(const struct dns_domain *domain, struct gc_arena *gc)
{
    struct dns_domain *new_list = NULL;
    struct dns_domain **new_entry = &new_list;

    while (domain)
    {
        ALLOC_OBJ_CLEAR_GC(*new_entry, struct dns_domain, gc);
        struct dns_domain *new_domain = *new_entry;
        *new_domain = *domain;
        new_entry = &new_domain->next;
        domain = domain->next;
    }

    return new_list;
}

static struct dns_server *
clone_dns_servers(const struct dns_server *server, struct gc_arena *gc)
{
    struct dns_server *new_list = NULL;
    struct dns_server **new_entry = &new_list;

    while (server)
    {
        ALLOC_OBJ_CLEAR_GC(*new_entry, struct dns_server, gc);
        struct dns_server *new_server = *new_entry;
        *new_server = *server;
        new_server->domains = clone_dns_domains(server->domains, gc);
        new_entry = &new_server->next;
        server = server->next;
    }

    return new_list;
}

struct dns_options
clone_dns_options(const struct dns_options *o, struct gc_arena *gc)
{
    struct dns_options clone;

    memset(&clone, 0, sizeof(clone));
    clone.search_domains = clone_dns_domains(o->search_domains, gc);
    clone.servers = clone_dns_servers(o->servers, gc);
    clone.servers_prepull = clone_dns_servers(o->servers_prepull, gc);
    clone.updown = o->updown;
    clone.updown_flags = o->updown_flags;
    clone.from_dhcp = o->from_dhcp;

    return clone;
}

/*
 * Freeze the configuration before the first pull. Subsequent connections
 * prepend routes to a shared, read-only tail using their own list heads.
 * DNS merging rewrites links, so the snapshot needs copies of those nodes.
 */
void
pre_connect_save(struct options *o)
{
    ASSERT(!o->pre_connect);
    struct options_pre_connect *pp;
    ALLOC_OBJ_CLEAR_GC(pp, struct options_pre_connect, &o->gc);
    pp->tuntap_options = o->tuntap_options;
    pp->foreign_option_index = o->foreign_option_index;
    pp->routes = clone_route_option_list(o->routes, &o->gc);
    pp->routes_ipv6 = clone_route_ipv6_option_list(o->routes_ipv6, &o->gc);
    pp->client_nat = clone_client_nat_option_list(o->client_nat, &o->gc);

    pp->ifconfig_local = o->ifconfig_local;
    pp->ifconfig_ipv6_local = o->ifconfig_ipv6_local;

    pp->route_default_gateway = o->route_default_gateway;
    pp->route_ipv6_default_gateway = o->route_ipv6_default_gateway;

    pp->dns_options = clone_dns_options(&o->dns_options, &o->gc);

    /* NCP related options that can be overwritten by a push */
    pp->ciphername = o->ciphername;
    pp->authname = o->authname;

    /* Ping related options should be reset to the config values on reconnect */
    pp->ping_rec_timeout = o->ping_rec_timeout;
    pp->ping_rec_timeout_action = o->ping_rec_timeout_action;
    pp->ping_send_timeout = o->ping_send_timeout;

    /* Miscellaneous Options */
    pp->comp = o->comp;

    o->pre_connect = pp;
}

void
pre_connect_restore(struct options *o)
{
    const struct options_pre_connect *pp = o->pre_connect;
    if (pp)
    {
        /* Drop the previous view, including lists first allocated by a
         * push. A DNS-only update must not reset the connection arena. */
        gc_reset(&o->dns_options.gc);
        gc_reset(&o->pull_gc);
        o->tuntap_options = pp->tuntap_options;
        o->routes = clone_route_option_list(pp->routes, &o->pull_gc);
        o->routes_ipv6 = clone_route_ipv6_option_list(pp->routes_ipv6, &o->pull_gc);
        o->client_nat = clone_client_nat_option_list(pp->client_nat, &o->pull_gc);

        o->ifconfig_local = pp->ifconfig_local;
        o->ifconfig_ipv6_local = pp->ifconfig_ipv6_local;
        o->route_default_gateway = pp->route_default_gateway;
        o->route_ipv6_default_gateway = pp->route_ipv6_default_gateway;
        o->dns_options = clone_dns_options(&pp->dns_options, &o->pull_gc);

        o->foreign_option_index = pp->foreign_option_index;

        o->ciphername = pp->ciphername;
        o->authname = pp->authname;

        o->ping_rec_timeout = pp->ping_rec_timeout;
        o->ping_rec_timeout_action = pp->ping_rec_timeout_action;
        o->ping_send_timeout = pp->ping_send_timeout;

        /* Miscellaneous Options */
        o->comp = pp->comp;
    }

    o->push_continuation = 0;
    o->push_option_types_found = 0;
    o->push_update_options_found = 0;
    o->imported_protocol_flags = 0;
    o->pushed_acc_max_message_length = 0;
    o->pushed_acc_negotiated_protocols = NULL;
}
