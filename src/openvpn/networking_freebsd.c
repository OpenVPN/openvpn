#ifdef HAVE_CONFIG_H
#include "config.h"
#endif
#include "syshead.h"
#include "errlevel.h"
#include "run_command.h"
#include "networking.h"

#ifdef TARGET_FREEBSD
#include <sys/param.h>
#include <net/route.h>
#endif

#if defined(TARGET_FREEBSD) || defined(TARGET_DRAGONFLY)

static int
net_route_v4(const char *op, const in_addr_t *dst, int prefixlen, const in_addr_t *gw,
             const char *iface, int table, int metric)
{
    char buf[INET_ADDRSTRLEN];
    in_addr_t _dst = ntohl(*dst);
    struct argv argv = argv_new();

    ASSERT(gw || iface);

    /* if we have a gateway (GW != NULL) install route to gateway IP
     * if not, install "connected" route to interface
     * (needed to make 'ifconfig-push IPs outside server subnet' work)
     */
    argv_printf(&argv, "%s %s -net %s/%d", ROUTE_PATH, op,
                inet_ntop(AF_INET, &_dst, buf, sizeof(buf)), prefixlen);
    if (gw)
    {
        in_addr_t _gw = ntohl(*gw);
        argv_printf_cat(&argv, "%s", inet_ntop(AF_INET, &_gw, buf, sizeof(buf)));
    }
    else
    {
        argv_printf_cat(&argv, "-iface %s", iface);
    }
#if defined(TARGET_FREEBSD) /* DragonFly has no multiple FIB support */
    /* without -fib, route(8) uses the FIB of the process */
    if (table >= 0)
    {
        argv_printf_cat(&argv, "-fib %d", table);
    }
#if __FreeBSD_version >= 1600019
    /* Without a metric, route delete matches with any metric. */
    argv_printf_cat(&argv, "-metric %d", metric > 0 ? metric : RT_DEFAULT_METRIC);
#endif
#endif

    argv_msg(D_ROUTE, &argv);
    const bool status = openvpn_execve_check(&argv, NULL, 0, "ERROR: route command failed");

    argv_free(&argv);

    return status ? 0 : -1;
}

static int
net_route_v6(const char *op, const struct in6_addr *dst, int prefixlen, const struct in6_addr *gw,
             const char *iface, int table, int metric)
{
    char buf[INET6_ADDRSTRLEN];
    struct argv argv = argv_new();

    ASSERT(gw || iface);

    /* if we have a gateway (GW != NULL) install route to gateway IP
     * if not, install "connected" route to interface
     * (needed to make 'ifconfig-push IPs outside server subnet' work)
     */
    argv_printf(&argv, "%s %s -inet6 %s/%d", ROUTE_PATH, op,
                inet_ntop(AF_INET6, dst, buf, sizeof(buf)), prefixlen);
    if (gw && iface && IN6_IS_ADDR_LINKLOCAL(gw))
    {
        /* a link-local gateway needs the interface as scope */
        argv_printf_cat(&argv, "%s%%%s", inet_ntop(AF_INET6, gw, buf, sizeof(buf)), iface);
    }
    else if (gw)
    {
        argv_printf_cat(&argv, "%s", inet_ntop(AF_INET6, gw, buf, sizeof(buf)));
    }
    else
    {
        argv_printf_cat(&argv, "-iface %s", iface);
    }
#if defined(TARGET_FREEBSD) /* DragonFly has no multiple FIB support */
    if (table >= 0)
    {
        argv_printf_cat(&argv, "-fib %d", table);
    }
#if __FreeBSD_version >= 1600019
    argv_printf_cat(&argv, "-metric %d", metric > 0 ? metric : RT_DEFAULT_METRIC);
#endif
#endif

    argv_msg(D_ROUTE, &argv);
    const bool status = openvpn_execve_check(&argv, NULL, 0, "ERROR: route command failed");

    argv_free(&argv);

    return status ? 0 : -1;
}

int
net_route_v4_add(const openvpn_net_ctx_t *ctx, const in_addr_t *dst, int prefixlen, const in_addr_t *gw,
                 const char *iface, int table, int metric)
{
    return net_route_v4("add", dst, prefixlen, gw, iface, table, metric);
}

int
net_route_v6_add(const openvpn_net_ctx_t *ctx, const struct in6_addr *dst, int prefixlen,
                 const struct in6_addr *gw, const char *iface, int table, int metric)
{
    return net_route_v6("add", dst, prefixlen, gw, iface, table, metric);
}

int
net_route_v4_del(const openvpn_net_ctx_t *ctx, const in_addr_t *dst, int prefixlen, const in_addr_t *gw,
                 const char *iface, int table, int metric)
{
    return net_route_v4("delete", dst, prefixlen, gw, iface, table, metric);
}

int
net_route_v6_del(const openvpn_net_ctx_t *ctx, const struct in6_addr *dst, int prefixlen,
                 const struct in6_addr *gw, const char *iface, int table, int metric)
{
    return net_route_v6("delete", dst, prefixlen, gw, iface, table, metric);
}

#endif /* if defined(TARGET_FREEBSD) || defined(TARGET_DRAGONFLY) */
