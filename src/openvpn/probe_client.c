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

/* One probe socket per address family in use. */
#define PROBE_AF_V4    0
#define PROBE_AF_V6    1
#define PROBE_AF_COUNT 2

/* [opcode | key_id] [client session id] [probe request TLV] */
#define PROBE_PACKET_LEN (1 + SID_SIZE + CTRL_MSG_TLV_HEADER_LEN + PROBE_REQUEST_LEN)

/* One probe, to an address and port. Connection entries that resolve to the
 * same address and port share it. */
struct probe
{
    struct openvpn_sockaddr dest;
    socklen_t destlen;
    bool sent;
    bool answered;
    uint64_t request_id; /* random, so a reply cannot be forged without having
                          * seen the probe */
    struct probe_reply reply;
};

struct probe_run
{
    socket_descriptor_t sd[PROBE_AF_COUNT]; /* SOCKET_UNDEFINED if that AF is unavailable */
    struct probe *probes;
    int n_probes;
    int pending; /* probes sent and not answered yet */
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

/* af is an int so callers can pass addrinfo::ai_family without a narrowing
 * conversion. */
static int
probe_af_index(int af)
{
    return (af == AF_INET6) ? PROBE_AF_V6 : PROBE_AF_V4;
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
    const socket_descriptor_t sd = run->sd[probe_af_index(p->dest.addr.sa.sa_family)];
    if (sd == SOCKET_UNDEFINED)
    {
        return false; /* family not probed, see probe_sockets_open() */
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

/* Return the probe to addr, adding one if there is none yet, or NULL if the
 * wave is full. */
static struct probe *
probe_add(struct probe_run *run, const struct sockaddr *addr, socklen_t addrlen)
{
    struct openvpn_sockaddr dest;
    CLEAR(dest);
    memcpy(&dest, addr, (size_t)addrlen);
    for (int k = 0; k < run->n_probes; k++)
    {
        if (addr_port_match(&run->probes[k].dest, &dest))
        {
            return &run->probes[k];
        }
    }
    if (run->n_probes == PROBE_WAVE_MAX)
    {
        return NULL;
    }
    struct probe *p = &run->probes[run->n_probes++];
    *p = (struct probe){ .dest = dest, .destlen = addrlen };
    return p;
}

/* Open a probe socket for each address family in use, with the socket options
 * of the connection socket. Returns the number of sockets opened. */
static int
probe_sockets_open(struct probe_run *run, const bool need[PROBE_AF_COUNT], const struct options *o)
{
    static const int families[PROBE_AF_COUNT] = { AF_INET, AF_INET6 };
    const struct socket_buffer_size sbs = { .rcvbuf = o->rcvbuf, .sndbuf = o->sndbuf };
    int opened = 0;

    for (int i = 0; i < PROBE_AF_COUNT; i++)
    {
        if (!need[i])
        {
            continue;
        }
        run->sd[i] = create_socket_udp_configured((sa_family_t)families[i], o->sockflags, &sbs,
                                                  o->mark, o->bind_dev, NULL, false, true);
        if (run->sd[i] == SOCKET_UNDEFINED)
        {
            msg(D_LOW, "server-probe: no usable %s socket, not probing %s remotes",
                addr_family_name(families[i]), addr_family_name(families[i]));
            continue;
        }
        /* select() can report a datagram that is then dropped, e.g. for a bad
         * checksum, so a blocking recvfrom() could wait past the deadline. */
        set_nonblock(run->sd[i]);
#ifdef TARGET_ANDROID
        /* Keep the probes out of the tunnel. Done before the wave is timed,
         * as the call waits for the GUI. A local peer is not protected, so
         * pass a non-local one. */
        for (int k = 0; k < run->n_probes; k++)
        {
            const struct sockaddr *sa = &run->probes[k].dest.addr.sa;
            if (probe_af_index(sa->sa_family) == i && !addr_local(sa))
            {
                protect_fd_nonlocal(run->sd[i], sa);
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
    for (int i = 0; i < PROBE_AF_COUNT; i++)
    {
        if (run->sd[i] != SOCKET_UNDEFINED)
        {
            openvpn_close_socket(run->sd[i]);
            run->sd[i] = SOCKET_UNDEFINED;
        }
    }
}

/* Record a received datagram if it answers one of our probes, from the address
 * and port that probe went to. */
static void
probe_handle_reply(struct probe_run *run, const uint8_t *data, int len,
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
        if (p->sent && !p->answered && probe_reply_answers(&reply, from, p->request_id, &p->dest))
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
        for (int i = 0; i < PROBE_AF_COUNT; i++)
        {
            if (run->sd[i] != SOCKET_UNDEFINED)
            {
                openvpn_fd_set(run->sd[i], &readfds);
                if (run->sd[i] > maxsd)
                {
                    maxsd = run->sd[i];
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

        for (int i = 0; i < PROBE_AF_COUNT; i++)
        {
            if (run->sd[i] == SOCKET_UNDEFINED || !openvpn_fd_isset(run->sd[i], &readfds))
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
            int len = (int)recvfrom(run->sd[i], (char *)data, (int)sizeof(data), 0,
                                    (struct sockaddr *)&from, &fromlen);
            if (len > 0 && len <= TLS_CHANNEL_BUF_SIZE)
            {
                probe_handle_reply(run, data, len, &from);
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

    /* The probe sockets are not bound to a local address yet, so a remote whose
     * connection socket is would be probed from a different source. The probes
     * are not wrapped yet either, and must not go out in plaintext where the
     * connection is wrapped. */
    for (int i = 0; i < l->len; i++)
    {
        const struct connection_entry *ce = l->array[i];
        if (!probe_eligible(ce))
        {
            continue;
        }
        if (ce->bind_local)
        {
            l->probed = true;
            msg(M_INFO, "server-probe: %s:%s binds a local address (--local, --lport, --bind,"
                        " or no --client/--pull/--nobind); not probing, using configured order",
                ce->remote, ce->remote_port);
            return;
        }
        if (ce->tls_auth_file || ce->tls_crypt_file || ce->tls_crypt_v2_file)
        {
            l->probed = true;
            msg(M_INFO, "server-probe: %s:%s uses --tls-auth, --tls-crypt or --tls-crypt-v2;"
                        " not probing, using configured order",
                ce->remote, ce->remote_port);
            return;
        }
    }

    struct gc_arena gc = gc_new();
    struct probe_run run = { .sd = { SOCKET_UNDEFINED, SOCKET_UNDEFINED } };
    run.probes = gc_malloc(sizeof(*run.probes) * (size_t)l->len, true, &gc);
    struct probe **probe_of = gc_malloc(sizeof(*probe_of) * (size_t)l->len, true, &gc);
    struct probe_result *results = gc_malloc(sizeof(*results) * (size_t)l->len, true, &gc);

    /* Resolve every remote first, so only the address families in use get a
     * probe socket. ce->af honours a udp4/udp6 remote, as the connection does. */
    bool need_af[PROBE_AF_COUNT] = { false, false };
    int beyond = 0; /* entries not probed, as the wave is full */
    for (int i = 0; i < l->len; i++)
    {
        results[i].index = i;

        const struct connection_entry *ce = l->array[i];
        if (!probe_eligible(ce) || c->sig->signal_received)
        {
            continue;
        }
        /* with --preresolve the address is already in the cache */
        const unsigned int flags = GETADDR_RESOLVE | GETADDR_TRY_ONCE | GETADDR_DATAGRAM;
        struct addrinfo *ai = NULL;
        const bool cached = get_cached_dns_entry(c->c1.dns_cache, ce->remote, ce->remote_port,
                                                 ce->af, flags, &ai)
                            == 0;
        if (!cached
            && (openvpn_getaddrinfo(flags, ce->remote, ce->remote_port, 0, c->sig, ce->af, &ai) != 0
                || !ai))
        {
            msg(D_LOW, "server-probe: %s:%s: could not resolve", ce->remote, ce->remote_port);
            continue;
        }
        /* the first address, as getaddrinfo() ordered them */
        if (ai->ai_family == AF_INET || ai->ai_family == AF_INET6)
        {
            probe_of[i] = probe_add(&run, ai->ai_addr, (socklen_t)ai->ai_addrlen);
            need_af[probe_af_index(ai->ai_family)] |= probe_of[i] != NULL;
            beyond += probe_of[i] == NULL;
        }
        if (!cached)
        {
            freeaddrinfo(ai);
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
        gc_free(&gc);
        return; /* probe again after the restart */
    }
    if (probe_sockets_open(&run, need_af, &c->options) == 0)
    {
        l->probed = true;
        msg(M_INFO, "server-probe: nothing to probe; using configured order");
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

    /* Credit each entry with its probe's outcome and log it, while results[i]
     * still maps to array[i]. */
    int probed = 0, responded = 0, unprobed = 0;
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
        probed++;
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
    if (unprobed || beyond)
    {
        msg(D_LOW, "server-probe: %d remote(s) not probed (no usable socket, or beyond %d probes)",
            unprobed + beyond, PROBE_WAVE_MAX);
    }

    /* Rank best-first and reorder the connection list accordingly. Without a
     * round-trip time every responder is a candidate, so the margin is moot. */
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
