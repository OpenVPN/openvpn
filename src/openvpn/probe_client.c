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

#ifdef _WIN32
#include <timeapi.h> /* timeBeginPeriod() */
#endif

#include "probe_client.h"
#include "openvpn.h"
#include "probe.h"
#include "ssl_pkt.h"
#include "session_id.h"
#include "socket.h"
#include "socket_util.h"
#include "resolve.h"
#include "otime.h"
#include "fdmisc.h"
#include "crypto.h"
#include "error.h"

#include "memdbg.h"

/* Ceiling on the whole probe phase, however the cut-off below falls. It is
 * also how long we wait when no remote answers. */
#define PROBE_WINDOW_MS 500

/* Gap between two consecutive probe transmissions. Probes go out spread rather
 * than back to back, so a long remote list does not arrive at the first hop as
 * one burst. The gap is not idle: replies are collected during it. */
#define PROBE_SPACING_MS 5

/* How long we keep listening after the first reply, or after the final probe
 * sent if that came later. Until the first reply we wait for one, up to the
 * window; after it the other remotes get this long to be comparable. */
#define PROBE_CUTOFF_MS 50

/* Most probes sent in one wave. Remotes beyond it are not probed and keep
 * their configured order behind the ones that answered. */
#define PROBE_WAVE_MAX 32

/* [opcode | key_id] [client session id] [probe request TLV] */
#define PROBE_PACKET_LEN (1 + SID_SIZE + CTRL_MSG_TLV_HEADER_LEN + PROBE_REQUEST_LEN)

/* A probe socket, bound like the connection socket of its remotes. One per
 * address family and local binding in use. */
struct probe_socket
{
    socket_descriptor_t sd; /* SOCKET_UNDEFINED until opened, or if that failed */
    int af;
    bool bind_local;        /* the connection socket binds locally */
    const char *local_host; /* --local, or NULL for any address */
    const char *local_port;
    struct addrinfo *bind_addr;
    bool bind_addr_cached; /* owned by the DNS cache, not to be freed */
    bool used;             /* has a probe; else all its remotes are beyond the wave */
};

/* One probe, to an address and port from one probe socket. Connection entries
 * that resolve to the same address and port, bound alike, share it. */
struct probe
{
    struct openvpn_sockaddr dest;
    socklen_t destlen;
    struct probe_socket *sock; /* the socket it leaves from */
    bool sent;
    bool answered;
    uint64_t request_id; /* random, so a reply cannot be forged without having
                          * seen the probe */
    struct probe_reply reply;
};

struct probe_run
{
    struct probe_socket *socks;
    int n_socks;
    struct probe *probes;
    int n_probes;
    int pending; /* probes sent and not answered yet */
    int beyond;  /* entries not probed, as the wave was full */
    struct session_id client_sid;
    struct probe_request req;
    uint8_t packet[PROBE_PACKET_LEN];
    struct timeval last_send;   /* when the most recent probe went out */
    struct timeval first_reply; /* arrival of the first reply */
    bool got_reply;             /* first_reply is set */
    struct timeval window_end;  /* ceiling for the whole run */
};

/* Windows waits in ~15.6 ms ticks by default, coarser than the 5 ms spacing
 * and the 50 ms cut-off (32 gaps would take the whole window), so ask for 1 ms
 * during the run. Returns whether it was raised, for
 * probe_timer_resolution_end(). */
static bool
probe_timer_resolution_begin(void)
{
#ifdef _WIN32
    return timeBeginPeriod(1) == TIMERR_NOERROR;
#else
    return false;
#endif
}

static void
probe_timer_resolution_end(bool raised)
{
#ifdef _WIN32
    if (raised)
    {
        timeEndPeriod(1);
    }
#else
    (void)raised;
#endif
}

/* dest = base + ms */
static void
probe_tv_add_ms(struct timeval *dest, const struct timeval *base, long ms)
{
    dest->tv_sec = base->tv_sec + ms / 1000;
    dest->tv_usec = base->tv_usec + (ms % 1000) * 1000;
    if (dest->tv_usec >= 1000000)
    {
        dest->tv_sec += 1;
        dest->tv_usec -= 1000000;
    }
}

/* Is a strictly before b? */
static bool
probe_tv_before(const struct timeval *a, const struct timeval *b)
{
    return (a->tv_sec != b->tv_sec) ? (a->tv_sec < b->tv_sec) : (a->tv_usec < b->tv_usec);
}

/* Can this entry be probed? Only a direct UDP remote can answer. CE_DISABLED
 * entries are skipped by next_connection_entry(), so probing them would rank a
 * remote we are never going to use. */
static bool
probe_eligible(const struct connection_entry *ce)
{
    return ce->remote && proto_is_udp(ce->proto) && !ce->socks_proxy_server
           && !(ce->flags & CE_DISABLED);
}

/* Send probe p, under a fresh random request_id. The packet is the
 * plaintext
 *   [opcode | key_id=0] [client session id] [probe request TLV]
 * that tls_wrap_control_v2_standalone() builds on the server, minus the
 * control-channel wrapping, which is a follow-up. */
static bool
probe_send(struct probe_run *run, struct probe *p)
{
    const socket_descriptor_t sd = p->sock->sd;
    if (sd == SOCKET_UNDEFINED)
    {
        return false; /* see probe_sockets_open() */
    }

    struct buffer probe;
    buf_set_write(&probe, run->packet, sizeof(run->packet));
    if (!rand_bytes((uint8_t *)&p->request_id, sizeof(p->request_id)))
    {
        msg(D_LOW, "server-probe: no randomness available for a probe");
        return false;
    }
    run->req.request_id = p->request_id;
    if (!buf_write_u8(&probe, (uint8_t)(P_CONTROL_V2 << P_OPCODE_SHIFT))
        || !session_id_write(&run->client_sid, &probe) || !probe_request_write(&probe, &run->req))
    {
        msg(D_LOW, "server-probe: could not build a probe");
        return false;
    }
    ASSERT(BLEN(&probe) == (int)PROBE_PACKET_LEN);

    if (sendto(sd, (const char *)BPTR(&probe), PROBE_PACKET_LEN, 0,
               (const struct sockaddr *)&p->dest, p->destlen)
        < 0)
    {
        msg(D_LOW | M_ERRNO, "server-probe: probe send failed");
        return false;
    }
    openvpn_gettimeofday(&run->last_send, NULL);
    p->sent = true;
    run->pending++;
    return true;
}

/* Return the probe to addr from socket sock, adding one if there is none yet,
 * or NULL if the wave is full. */
static struct probe *
probe_add(struct probe_run *run, const struct sockaddr *addr, socklen_t addrlen,
          struct probe_socket *sock)
{
    struct openvpn_sockaddr dest;
    CLEAR(dest);
    memcpy(&dest, addr, (size_t)addrlen);
    for (int k = 0; k < run->n_probes; k++)
    {
        if (run->probes[k].sock == sock && addr_port_match(&run->probes[k].dest, &dest))
        {
            return &run->probes[k];
        }
    }
    if (run->n_probes == PROBE_WAVE_MAX)
    {
        run->beyond++;
        return NULL;
    }
    struct probe *p = &run->probes[run->n_probes++];
    *p = (struct probe){ .dest = dest, .destlen = addrlen, .sock = sock };
    sock->used = true;
    return p;
}

/* Return the probe socket for family af, bound to local_host and local_port if
 * bind_local, adding one if there is none yet. Takes over bind_addr. */
static struct probe_socket *
probe_socket_for(struct probe_run *run, int af, bool bind_local, const char *local_host,
                 const char *local_port, struct addrinfo *bind_addr, bool bind_addr_cached)
{
    for (int i = 0; i < run->n_socks; i++)
    {
        struct probe_socket *ps = &run->socks[i];
        if (ps->af == af && ps->bind_local == bind_local && streqnull(ps->local_host, local_host)
            && streqnull(ps->local_port, local_port))
        {
            if (bind_addr && !bind_addr_cached)
            {
                freeaddrinfo(bind_addr);
            }
            return ps;
        }
    }
    struct probe_socket *ps = &run->socks[run->n_socks++];
    *ps = (struct probe_socket){ .sd = SOCKET_UNDEFINED,
                                 .af = af,
                                 .bind_local = bind_local,
                                 .local_host = local_host,
                                 .local_port = local_port,
                                 .bind_addr = bind_addr,
                                 .bind_addr_cached = bind_addr_cached };
    return ps;
}

/* Open the probe sockets that have a probe, with the connection socket's
 * options. IPv6 ones are IPv6-only, so they can share a port with an IPv4 one.
 * Returns the number opened. */
static int
probe_sockets_open(struct probe_run *run, const struct options *o)
{
    const struct socket_buffer_size sbs = { .rcvbuf = o->rcvbuf, .sndbuf = o->sndbuf };
    int opened = 0;

    for (int i = 0; i < run->n_socks; i++)
    {
        struct probe_socket *ps = &run->socks[i];
        if (!ps->used)
        {
            continue;
        }

        ps->sd = create_socket_udp_configured((sa_family_t)ps->af, o->sockflags, &sbs, o->mark,
                                              o->bind_dev, ps->bind_addr, ps->af == AF_INET6, true);
        if (ps->sd == SOCKET_UNDEFINED)
        {
            if (ps->bind_local)
            {
                msg(D_LOW, "server-probe: no usable %s socket bound to %s:%s, not probing its remotes",
                    addr_family_name(ps->af), np(ps->local_host), np(ps->local_port));
            }
            else
            {
                msg(D_LOW, "server-probe: no usable %s socket, not probing its remotes",
                    addr_family_name(ps->af));
            }
            continue;
        }
        /* select() can report a datagram that is then dropped, e.g. for a bad
         * checksum, so a blocking recvfrom() could wait past the deadline. */
        set_nonblock(ps->sd);
#ifdef TARGET_ANDROID
        /* Keep the probes out of the tunnel. Done before the wave is timed,
         * as the call waits for the GUI. A local peer is not protected, so
         * pass a non-local one. */
        for (int k = 0; k < run->n_probes; k++)
        {
            const struct sockaddr *sa = &run->probes[k].dest.addr.sa;
            if (run->probes[k].sock == ps && !addr_local(sa))
            {
                protect_fd_nonlocal(ps->sd, sa);
                break;
            }
        }
#endif
        opened++;
    }
    return opened;
}

static void
probe_sockets_close(struct probe_run *run)
{
    for (int i = 0; i < run->n_socks; i++)
    {
        struct probe_socket *ps = &run->socks[i];
        if (ps->sd != SOCKET_UNDEFINED)
        {
            openvpn_close_socket(ps->sd);
            ps->sd = SOCKET_UNDEFINED;
        }
        if (ps->bind_addr && !ps->bind_addr_cached)
        {
            freeaddrinfo(ps->bind_addr);
        }
        ps->bind_addr = NULL;
    }
}

/* Record a datagram received on socket ps if it answers one of our probes
 * from that socket, from the address and port that probe went to. */
static void
probe_handle_reply(struct probe_run *run, const struct probe_socket *ps, const uint8_t *data, int len,
                   const struct openvpn_sockaddr *from)
{
    struct buffer buf;
    buf_set_read(&buf, data, (size_t)len);
    struct probe_reply reply;
    if (!probe_reply_from_packet(&buf, &reply))
    {
        return;
    }

    for (int k = 0; k < run->n_probes; k++)
    {
        struct probe *p = &run->probes[k];
        if (p->sent && !p->answered && p->sock == ps
            && probe_reply_answers(&reply, from, p->request_id, &p->dest))
        {
            p->answered = true;
            p->reply = reply;
            run->pending--;
            if (!run->got_reply)
            {
                openvpn_gettimeofday(&run->first_reply, NULL);
                run->got_reply = true;
            }
            return;
        }
    }
}

/* Receive replies until deadline. With final, also return once no probe is
 * pending, or once the first reply arrives, as it moves the cut-off. */
static void
probe_receive_until(struct probe_run *run, const struct timeval *deadline, bool final)
{
    const bool had_reply = run->got_reply;
    while (!final || (run->pending > 0 && run->got_reply == had_reply))
    {
        struct timeval tnow, timeout;
        openvpn_gettimeofday(&tnow, NULL);
        if (!probe_tv_before(&tnow, deadline))
        {
            return;
        }
        tv_delta(&timeout, &tnow, deadline);

        fd_set readfds;
        FD_ZERO(&readfds);
        socket_descriptor_t maxsd = 0;
        for (int i = 0; i < run->n_socks; i++)
        {
            const socket_descriptor_t sd = run->socks[i].sd;
            if (sd != SOCKET_UNDEFINED)
            {
                openvpn_fd_set(sd, &readfds);
                if (sd > maxsd)
                {
                    maxsd = sd;
                }
            }
        }
        const int ready = openvpn_select(maxsd + 1, &readfds, NULL, NULL, &timeout);
        if (ready < 0 && openvpn_errno() == EINTR)
        {
            continue; /* a signal we do not act on, e.g. SIGUSR2 */
        }
        if (ready <= 0)
        {
            return; /* deadline reached, or error */
        }

        for (int i = 0; i < run->n_socks; i++)
        {
            const socket_descriptor_t sd = run->socks[i].sd;
            if (sd == SOCKET_UNDEFINED || !openvpn_fd_isset(sd, &readfds))
            {
                continue;
            }
            /* A reply may carry TLVs we do not know yet and must skip, so take
             * up to a control channel packet. One byte more tells a longer,
             * truncated datagram apart, which we cannot read and drop. */
            uint8_t data[TLS_CHANNEL_BUF_SIZE + 1];
            struct openvpn_sockaddr from;
            CLEAR(from);
            socklen_t fromlen = sizeof(from);
            int len = (int)recvfrom(sd, (char *)data, (int)sizeof(data), 0,
                                    (struct sockaddr *)&from, &fromlen);
            if (len > 0 && len <= TLS_CHANNEL_BUF_SIZE)
            {
                probe_handle_reply(run, &run->socks[i], data, len, &from);
            }
        }
    }
}

/* Send one wave of probes PROBE_SPACING_MS apart, collecting replies in the
 * gaps. Then wait for the first reply, up to the window, and listen on until
 * PROBE_CUTOFF_MS after it, or after the final probe if that came later. */
static void
probe_wave(struct probe_run *run, const struct signal_info *sig)
{
    for (int k = 0; k < run->n_probes && !sig->signal_received; k++)
    {
        if (!probe_send(run, &run->probes[k]))
        {
            continue;
        }

        struct timeval gap_end;
        probe_tv_add_ms(&gap_end, &run->last_send, PROBE_SPACING_MS);
        if (probe_tv_before(&run->window_end, &gap_end))
        {
            gap_end = run->window_end;
        }
        probe_receive_until(run, &gap_end, false);
    }

    /* Before a reply the deadline is the window's end; the first reply
     * shortens it, so compute it again then. */
    while (run->pending > 0 && !sig->signal_received)
    {
        struct timeval deadline = run->window_end;
        if (run->got_reply)
        {
            const struct timeval *anchor = &run->last_send;
            if (probe_tv_before(anchor, &run->first_reply))
            {
                anchor = &run->first_reply;
            }
            probe_tv_add_ms(&deadline, anchor, PROBE_CUTOFF_MS);
            if (probe_tv_before(&run->window_end, &deadline))
            {
                deadline = run->window_end;
            }
        }
        const bool had_reply = run->got_reply;
        probe_receive_until(run, &deadline, true);
        if (run->got_reply == had_reply)
        {
            break;
        }
    }
}

/* Permute the connection list so entries appear in ranked order. */
static void
probe_apply_order(struct connection_list *l, const struct probe_result *ranked,
                  struct gc_arena *gc)
{
    struct connection_entry **reordered = gc_malloc(sizeof(*reordered) * (size_t)l->len, false, gc);
    for (int i = 0; i < l->len; i++)
    {
        reordered[i] = l->array[ranked[i].index];
    }
    memcpy(l->array, reordered, sizeof(*l->array) * (size_t)l->len);
}

/* Is any probed remote wrapped? The probes are not wrapped yet, and must not
 * go out in plaintext where the connection is wrapped. */
static bool
probe_any_wrapped(const struct connection_list *l)
{
    for (int i = 0; i < l->len; i++)
    {
        const struct connection_entry *ce = l->array[i];
        if (probe_eligible(ce) && (ce->tls_auth_file || ce->tls_crypt_file || ce->tls_crypt_v2_file))
        {
            msg(M_INFO, "server-probe: %s:%s uses --tls-auth, --tls-crypt or --tls-crypt-v2;"
                        " not probing, using configured order",
                ce->remote, ce->remote_port);
            return true;
        }
    }
    return false;
}

/* Resolve ce, and where it binds locally its local address, and add its probe.
 * Returns the probe, or NULL if ce is not probed. ce->af honours a
 * udp4/udp6 remote, as the connection does. With --preresolve the addresses
 * are already in the cache. */
static struct probe *
probe_resolve_remote(struct context *c, const struct connection_entry *ce, struct probe_run *run)
{
    const unsigned int flags = GETADDR_RESOLVE | GETADDR_TRY_ONCE | GETADDR_DATAGRAM;
    int af = ce->af;

    /* Bind as the connection socket will, so the probe passes the same
     * firewall and NAT. A --local address also sets the remote's family. */
    const char *local_host = NULL, *local_port = NULL;
    struct addrinfo *bind_addr = NULL;
    bool bind_cached = false;
    if (ce->bind_local)
    {
        link_socket_local_endpoint(&c->options, ce, 0, &local_host, &local_port);
        const unsigned int bflags = flags | GETADDR_PASSIVE;
        bind_cached =
            get_cached_dns_entry(c->c1.dns_cache, local_host, local_port, af, bflags, &bind_addr) == 0;
        if (!bind_cached
            && openvpn_getaddrinfo(bflags, local_host, local_port, 0, c->sig, af, &bind_addr) != 0)
        {
            msg(D_LOW, "server-probe: %s:%s: could not resolve local address %s:%s", ce->remote,
                ce->remote_port, np(local_host), np(local_port));
            return NULL;
        }
        if (local_host)
        {
            af = bind_addr->ai_family;
        }
    }

    struct addrinfo *ai = NULL;
    const bool cached =
        get_cached_dns_entry(c->c1.dns_cache, ce->remote, ce->remote_port, af, flags, &ai) == 0;
    if (!cached
        && (openvpn_getaddrinfo(flags, ce->remote, ce->remote_port, 0, c->sig, af, &ai) != 0 || !ai))
    {
        msg(D_LOW, "server-probe: %s:%s: could not resolve", ce->remote, ce->remote_port);
        if (bind_addr && !bind_cached)
        {
            freeaddrinfo(bind_addr);
        }
        return NULL;
    }

    /* the first address, as getaddrinfo() ordered them */
    struct probe *probe = NULL;
    if (ai->ai_family == AF_INET || ai->ai_family == AF_INET6)
    {
        struct probe_socket *sock = probe_socket_for(run, ai->ai_family, ce->bind_local, local_host,
                                                     local_port, bind_addr, bind_cached);
        probe = probe_add(run, ai->ai_addr, (socklen_t)ai->ai_addrlen, sock);
    }
    else if (bind_addr && !bind_cached)
    {
        freeaddrinfo(bind_addr);
    }
    if (!cached)
    {
        freeaddrinfo(ai);
    }
    return probe;
}

/* Credit each entry with the outcome of its probe, probe_of[i] for entry i,
 * and log it. Returns how many entries answered; *probed is set to how many
 * were probed. */
static int
probe_collect_results(const struct connection_list *l, const struct probe_run *run,
                      struct probe *const *probe_of, struct probe_result *results, int *probed)
{
    int responded = 0, unprobed = 0;
    *probed = 0;
    for (int i = 0; i < l->len; i++)
    {
        const struct connection_entry *ce = l->array[i];
        const struct probe *p = probe_of[i];
        if (!p)
        {
            continue;
        }
        if (!p->sent)
        {
            unprobed++;
            continue;
        }
        (*probed)++;
        if (p->answered)
        {
            results[i].responded = true;
            results[i].reply = p->reply;
            responded++;
            msg(D_LOW, "server-probe: %s:%s answered (priority %d, weight %d)", ce->remote,
                ce->remote_port, p->reply.priority, p->reply.weight);
        }
        else
        {
            msg(D_LOW, "server-probe: %s:%s did not answer", ce->remote, ce->remote_port);
        }
    }
    if (unprobed || run->beyond)
    {
        msg(D_LOW, "server-probe: %d remote(s) not probed (no usable socket, or beyond %d probes)",
            unprobed + run->beyond, PROBE_WAVE_MAX);
    }
    return responded;
}

void
client_probe_and_order_remotes(struct context *c)
{
    /* Probe once per connection list, before its first connection attempt:
     * reconnects keep the probed order, a reloaded config is probed again.
     * With --ip-remote-hint every entry connects to the same address, and with
     * --remote-random-hostname not to the one we would resolve. */
    struct connection_list *l = c->options.connection_list;
    if (!c->options.server_probe || !l || l->probed || l->len <= 1 || c->options.ip_remote_hint
        || (c->options.sockflags & SF_HOST_RANDOMIZE))
    {
        return;
    }
    if (probe_any_wrapped(l))
    {
        l->probed = true;
        return;
    }

    struct gc_arena gc = gc_new();
    struct probe_run run = { .socks = gc_malloc(sizeof(*run.socks) * (size_t)l->len, true, &gc) };
    run.probes = gc_malloc(sizeof(*run.probes) * (size_t)l->len, true, &gc);
    struct probe **probe_of = gc_malloc(sizeof(*probe_of) * (size_t)l->len, true, &gc);
    struct probe_result *results = gc_malloc(sizeof(*results) * (size_t)l->len, true, &gc);

    /* Resolve every remote first, so only the probe sockets in use get opened. */
    for (int i = 0; i < l->len; i++)
    {
        results[i].index = i;
        if (probe_eligible(l->array[i]) && !c->sig->signal_received)
        {
            probe_of[i] = probe_resolve_remote(c, l->array[i], &run);
        }
    }

    /* All probes carry the same session id and timestamp, taken after
     * resolution so a slow resolver cannot make it stale; only the request_id
     * differs. We never continue a handshake from a reply, so ask for a probe
     * only: the server then answers connect_lifetime 0, and it does not mean
     * the connection is refused. */
    update_time();
    session_id_random(&run.client_sid);
    run.req = (struct probe_request){ .timestamp = (uint64_t)now,
                                      .flags = PROBE_REQUEST_FLAG_PROBE_ONLY };

    if (c->sig->signal_received)
    {
        probe_sockets_close(&run);
        gc_free(&gc);
        return; /* probe again after the restart */
    }
    if (probe_sockets_open(&run, &c->options) == 0)
    {
        l->probed = true;
        msg(M_INFO, "server-probe: nothing to probe; using configured order");
        probe_sockets_close(&run);
        gc_free(&gc);
        return;
    }

    struct timeval start;
    openvpn_gettimeofday(&start, NULL);
    probe_tv_add_ms(&run.window_end, &start, PROBE_WINDOW_MS);

    const bool timer_raised = probe_timer_resolution_begin();
    probe_wave(&run, c->sig);
    probe_timer_resolution_end(timer_raised);
    probe_sockets_close(&run);
    if (c->sig->signal_received)
    {
        gc_free(&gc);
        return; /* probe again after the restart */
    }
    l->probed = true;

    /* Rank best-first and reorder the connection list accordingly. Without a
     * round-trip time every responder is a candidate, so the margin is moot. */
    int probed;
    const int responded = probe_collect_results(l, &run, probe_of, results, &probed);
    probe_rank_results(results, l->len, -1, get_random);
    probe_apply_order(l, results, &gc);

    msg(M_INFO, "server-probe: %d of %d probed remote(s) answered; %s", responded, probed,
        responded ? "connecting best-first" : "keeping the configured order");
    for (int i = 0; i < l->len; i++)
    {
        msg(D_LOW, "server-probe:   %d. %s:%s", i + 1, l->array[i]->remote,
            l->array[i]->remote_port);
    }

    gc_free(&gc);
}
