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

#include "multi.h"
#include <inttypes.h>
#include "forward.h"
#include "multi_io.h"

#include "memdbg.h"
#include "ssl_pkt.h"
#include "sid_hash.h"
#include "probe.h"

#ifdef HAVE_SYS_INOTIFY_H
#include <sys/inotify.h>
#endif

/**
 * Send an already-built standalone control packet back to the peer that just
 * contacted us (c2.from), synchronously and without keeping any state.
 *
 * We do not want to keep state for a reply to an initial/out-of-band packet, so
 * we send it without queueing. If we hit EAGAIN on a busy socket the packet is
 * lost and the client simply retries -- an acceptable compromise that avoids
 * consuming server resources under attack.
 *
 * @param m       the server's multi_context
 * @param buf     the packet to send (built by a tls_*_standalone() helper)
 * @param prefix  msg() prefix to set for the duration of the send
 * @param detail  D_MULTI_DEBUG message describing the reply
 * @param sock    the socket to send the reply on
 */
static void
send_standalone_reply(struct multi_context *m, const struct buffer *buf,
                      const char *prefix, const char *detail,
                      struct link_socket *sock)
{
    struct context *c = &m->top;

    /* dco-win server requires prepend with sockaddr, so preserve offset */
    ASSERT(buf_init(&c->c2.buffers->aux_buf, buf->offset));
    buf_copy(&c->c2.buffers->aux_buf, buf);

    msg_set_prefix(prefix);
    c->c2.to_link = c->c2.buffers->aux_buf;
    c->c2.to_link_addr = &c->c2.from;
    msg(D_MULTI_DEBUG, "%s", detail);
    process_outgoing_link(c, sock);
    c->c2.to_link.len = 0;
    c->c2.to_link_addr = NULL;
    msg_set_prefix(NULL);
}

static void
send_hmac_reset_packet(struct multi_context *m, struct tls_pre_decrypt_state *state,
                       const struct tls_auth_standalone *tas, const struct session_id *sid,
                       bool request_resend_wkc, struct link_socket *sock)
{
    reset_packet_id_send(&state->tls_wrap_tmp.opt.packet_id.send);
    state->tls_wrap_tmp.opt.packet_id.rec.initialized = true;
    uint8_t header = 0 | (P_CONTROL_HARD_RESET_SERVER_V2 << P_OPCODE_SHIFT);
    struct buffer buf = tls_reset_standalone(&state->tls_wrap_tmp, tas, sid,
                                             &state->peer_session_id, header, request_resend_wkc);

    send_standalone_reply(m, &buf, "Connection Attempt",
                          "Reset packet from client, sending HMAC based reset challenge", sock);
}

/* Send a probe reply back to the peer that sent us a probe request,
 * synchronously and without keeping any state, as the reset path does. */
static void
send_probe_reply(struct multi_context *m, struct tls_pre_decrypt_state *state,
                 const struct tls_auth_standalone *tas, const struct probe_reply *reply,
                 const struct session_id *own_sid, struct link_socket *sock)
{
    struct gc_arena gc = gc_new();

    /* the message is the reply TLV and nothing else */
    struct buffer payload = alloc_buf_gc(CTRL_MSG_TLV_HEADER_LEN + PROBE_REPLY_LEN, &gc);
    if (!probe_reply_write(&payload, reply))
    {
        gc_free(&gc);
        return;
    }

    reset_packet_id_send(&state->tls_wrap_tmp.opt.packet_id.send);
    state->tls_wrap_tmp.opt.packet_id.rec.initialized = true;

    struct buffer buf =
        tls_wrap_control_v2_standalone(&state->tls_wrap_tmp, tas, own_sid, &payload);
    send_standalone_reply(m, &buf, "Server Probe", "Probe request from client, sending probe reply",
                          sock);

    gc_free(&gc);
}

/**
 * Verdict if this packet should create a new session. If a packet is invalid
 * or we send out an HMAC based challenge, we do not want to create a new
 * session.
 */
enum pre_decrypt_verdict
{
    /** This packet should not create a new session */
    PRE_DECRYPT_NO_ACTION,
    /** This packet creates a new session on the first packet on the session.
     * We only do this for legacy tls-crypt-v2 clients that do not work with
     * the HMAC cookie challenge approach where we need to keep the client
     * specific tls-crypt key to be able to decrypt the third packet */
    PRE_DECRYPT_CREATE_SESSION,
    /** Creates a new session. The HMAC challenge has been already completed
     * and the first two packets of the three way handshake are skipped in
     * the session setup */
    PRE_DECRYPT_CREATE_SESSION_SKIP
};

/** Returns a verdict if this packet should create a new session */
static enum pre_decrypt_verdict
do_pre_decrypt_check(struct multi_context *m, struct tls_pre_decrypt_state *state,
                     struct link_socket *sock)
{
    ASSERT(m->top.c2.tls_auth_standalone);

    enum first_packet_verdict verdict;

    const struct tls_auth_standalone *tas = m->top.c2.tls_auth_standalone;

    verdict = tls_pre_decrypt_lite(tas, state, &m->top.c2.from, &m->top.c2.buf);

    const uint8_t *hmac_key = m->top.c2.session_id_key;
    const struct openvpn_sockaddr *from = &m->top.c2.from.dest;
    int handwindow = m->top.options.handshake_window;

    if (verdict == VERDICT_VALID_RESET_V3 || verdict == VERDICT_VALID_RESET_V2)
    {
        /* Check if we are still below our limit for sending out
         * responses */
        if (!reflect_filter_rate_limit_check(m->initial_rate_limiter))
        {
            return PRE_DECRYPT_NO_ACTION;
        }
    }

    if (verdict == VERDICT_VALID_RESET_V3)
    {
        /* Extract the packet id to check if it has the special format that
         * indicates early negotiation support */
        struct packet_id_net pin;
        struct buffer tmp = m->top.c2.buf;
        ASSERT(buf_advance(&tmp, 1 + SID_SIZE));
        ASSERT(packet_id_read(&pin, &tmp, true));

        /* The most significant byte is 0x0f if early negotiation is supported */
        bool early_neg_support = ((pin.id & EARLY_NEG_MASK) & EARLY_NEG_START) == EARLY_NEG_START;

        /* All clients that support early negotiation and tls-crypt are assumed
         * to also support resending the WKc in the 2nd packet */
        if (early_neg_support)
        {
            /* Calculate the session ID HMAC for our reply and create reset packet */
            struct session_id sid =
                calculate_session_id_hmac(state->peer_session_id, from, hmac_key, handwindow, 0);
            send_hmac_reset_packet(m, state, tas, &sid, true, sock);

            return PRE_DECRYPT_NO_ACTION;
        }
        else
        {
            /* For tls-crypt-v2 we need to keep the state of the first packet
             * to store the unwrapped key if the client doesn't support resending
             * the wrapped key. Unless the user specifically disallowed
             * compatibility with such clients to avoid state exhaustion */
            if (tas->tls_wrap.opt.flags & CO_FORCE_TLSCRYPTV2_COOKIE)
            {
                struct gc_arena gc = gc_new();
                const char *peer = print_link_socket_actual(&m->top.c2.from, &gc);
                msg(D_MULTI_DEBUG,
                    "tls-crypt-v2 force-cookie is enabled, "
                    "ignoring connection attempt from old client (%s)",
                    peer);
                gc_free(&gc);
                return PRE_DECRYPT_NO_ACTION;
            }
            else
            {
                return PRE_DECRYPT_CREATE_SESSION;
            }
        }
    }
    else if (verdict == VERDICT_VALID_RESET_V2)
    {
        /* Calculate the session ID HMAC for our reply and create reset packet */
        struct session_id sid =
            calculate_session_id_hmac(state->peer_session_id, from, hmac_key, handwindow, 0);

        send_hmac_reset_packet(m, state, tas, &sid, false, sock);

        /* We have a reply do not create a new session */
        return PRE_DECRYPT_NO_ACTION;
    }
    else if (verdict == VERDICT_VALID_CONTROL_V1 || verdict == VERDICT_VALID_ACK_V1
             || verdict == VERDICT_VALID_WKC_V1)
    {
        /* ACK_V1 contains the peer id (our id) while CONTROL_V1 can but does not
         * need to contain the peer id */
        struct gc_arena gc = gc_new();

        bool pkt_is_ack = (verdict == VERDICT_VALID_ACK_V1);
        bool ret = check_session_hmac_and_pkt_id(state, from, hmac_key, handwindow, pkt_is_ack);
        enum pre_decrypt_verdict action = PRE_DECRYPT_NO_ACTION;

        const char *peer = print_link_socket_actual(&m->top.c2.from, &gc);
        uint8_t pkt_firstbyte = *BPTR(&m->top.c2.buf);
        int op = pkt_firstbyte >> P_OPCODE_SHIFT;

        if (!ret)
        {
            msg(D_MULTI_MEDIUM, "Packet (%s) with invalid or missing SID from"
                                " %s or wrong packet id",
                packet_opcode_name(op), peer);
        }
        else
        {
            msg(D_MULTI_MEDIUM,
                "Valid packet (%s) with HMAC challenge from peer (%s), "
                "accepting new connection.",
                packet_opcode_name(op), peer);
            action = PRE_DECRYPT_CREATE_SESSION_SKIP;
        }
        gc_free(&gc);

        return action;
    }
    else if (verdict == VERDICT_VALID_CONTROL_V2)
    {
        /* read_control_auth() has taken off the opcode, the session id and
         * any wrapping, so newbuf is positioned at the TLVs. */
        struct probe_request req = { 0 };
        enum probe_verdict probe =
            probe_request_check(&state->newbuf, (uint64_t)now, PROBE_TIMESTAMP_WINDOW, &req);
        if (probe == PROBE_INVALID)
        {
            return PRE_DECRYPT_NO_ACTION;
        }

        /* Check the stale budget first. Refused stale probes should not
         * deplete the main budget. */
        if (probe == PROBE_STALE && !reflect_filter_rate_limit_check(m->stale_probe_limiter))
        {
            return PRE_DECRYPT_NO_ACTION;
        }

        /* Charged only now that a reply is going out, so that the probes we
         * answer are capped exactly like the resets we answer. */
        if (!reflect_filter_rate_limit_check(m->initial_rate_limiter))
        {
            return PRE_DECRYPT_NO_ACTION;
        }

        struct probe_reply reply = { .request_id = req.request_id };

        /* We answer with the handshake's own stateless cookie, so we keep
         * nothing per probe and the reply can later stand in for our reset. */
        struct session_id sid =
            calculate_session_id_hmac(state->peer_session_id, from, hmac_key, handwindow, 0);

        send_probe_reply(m, state, tas, &reply, &sid, sock);

        /* a probe never creates a session */
        return PRE_DECRYPT_NO_ACTION;
    }

    /* VERDICT_INVALID */
    return PRE_DECRYPT_NO_ACTION;
}

/**
 * Handles a packet if no existing session exists for this incoming packet.
 *
 * It will either send a reply with a hmac cookie if this is the first
 * packet of a three-way handshake or create a multi_instance if it is a
 * packet that completes the three-way handshake.
 */
static struct multi_instance *
handle_connection_attempt(struct multi_context *m,
                          struct link_socket *sock,
                          const struct mroute_addr *real)
{
    struct gc_arena gc = gc_new();

    if (m->deferred_shutdown_signal.signal_received)
    {
        msg(D_MULTI_ERRORS,
            "MULTI: Connection attempt from %s ignored while server is "
            "shutting down",
            mroute_addr_print(real, &gc));
        gc_free(&gc);
        return NULL;
    }

    struct tls_pre_decrypt_state state = { 0 };
    struct multi_instance *mi = NULL;

    enum pre_decrypt_verdict verdict = do_pre_decrypt_check(m, &state, sock);

    if (verdict != PRE_DECRYPT_NO_ACTION)
    {
        /* This is an unknown session but with valid tls-auth/tls-crypt
         * (or no auth at all).  If this is the initial packet of a
         * session, we just send a reply with a HMAC session id and
         * do not generate a session slot */

        if (frequency_limit_event_allowed(m->new_connection_limiter))
        {
            /* a successful three-way handshake only counts against
             * connect-freq but not against connect-freq-initial */
            reflect_filter_rate_limit_decrease(m->initial_rate_limiter);

            mi = multi_create_instance(m, real, sock);
            if (mi)
            {
                multi_assign_peer_id(m, mi);

                struct tls_session *session =
                    &mi->context.c2.tls_multi->session[TM_INITIAL];

                if (verdict == PRE_DECRYPT_CREATE_SESSION_SKIP)
                {
                    ASSERT(session_id_defined(&state.peer_session_id));
                    mi->context.c2.tls_multi->n_sessions++;
                    session_skip_to_pre_start(session, &state, &m->top.c2.from);
                }
                multi_hash_sid_add(m, &state.peer_session_id, mi);
            }
        }
        else
        {
            msg(D_MULTI_ERRORS,
                "MULTI: Connection from %s would exceed new connection frequency limit as controlled by --connect-freq",
                mroute_addr_print(real, &gc));
        }
    }
    free_tls_pre_decrypt_state(&state);
    gc_free(&gc);
    return mi;
}

/**
 * Looks up an multi instance by its real address (IP and port)
 * @param m     multi context
 * @param real  Address to look up
 * @return      instance matching the address, NULL otherwise
 */
static struct multi_instance *
multi_get_instance_udp_real(struct multi_context *m, const struct mroute_addr *real)
{
    struct hash *hash = m->hash;
    const uint64_t hv = hash_value(hash, real);
    struct hash_bucket *bucket = hash_bucket(hash, hv);
    const struct hash_element *he = hash_lookup_fast(hash, bucket, real, hv);
    if (he)
    {
        return he->value;
    }
    return NULL;
}


static struct multi_instance *
multi_get_instance_udp_control(struct multi_context *m)
{
    /* Copy buffer, to a tmp buffer, so that reading the session does not
     * modify the internal pointers */
    struct buffer tmp = m->top.c2.buf;

    ASSERT(buf_len(&tmp) >= (int)(1 + SID_SIZE));

    /* op code */
    buf_advance(&tmp, 1);

    struct session_id sid = { 0 };
    session_id_read(&sid, &tmp);

    const struct hash_element *he_sid = multi_hash_sid_lookup(m, &sid);

    if (he_sid)
    {
        return he_sid->value;
    }

    return NULL;
}

/**
 * Get a client instance based on real address.  If
 * the instance doesn't exist, create it while
 * maintaining real address hash table atomicity.
 */
struct multi_instance *
multi_get_instance_udp_data(struct multi_context *m, bool *floated,
                            const struct mroute_addr *real,
                            const struct link_socket *sock)
{
    struct multi_instance *mi = NULL;

    const uint8_t *ptr = BPTR(&m->top.c2.buf);
    uint8_t op = ptr[0] >> P_OPCODE_SHIFT;
    bool v2 = (op == P_DATA_V2) && (m->top.c2.buf.len >= (1 + 3));
    bool peer_id_disabled = false;

    /* make sure buffer has enough length to read opcode (1 byte) and peer-id (3 bytes) */
    if (v2)
    {
        uint32_t peer_id = ((uint32_t)ptr[1] << 16) | ((uint32_t)ptr[2] << 8) | ((uint32_t)ptr[3]);
        peer_id_disabled = (peer_id == MAX_PEER_ID);

        if (!peer_id_disabled && (peer_id < m->max_clients) && (m->instances[peer_id]))
        {
            /* Floating on TCP will never be possible, so ensure we only process
             * UDP clients */
            if (m->instances[peer_id]->context.c2.link_sockets[0]->info.proto
                == sock->info.proto)
            {
                mi = m->instances[peer_id];
                *floated = !link_socket_actual_match(&mi->context.c2.from, &m->top.c2.from);

                if (*floated)
                {
                    /* reset prefix, since here we are not sure peer is the one it claims to be
                     */
                    ungenerate_prefix(mi);
                    struct gc_arena gc = gc_new();
                    msg(D_MULTI_MEDIUM, "Float requested for peer %" PRIu32 " to %s", peer_id,
                        mroute_addr_print(real, &gc));
                    gc_free(&gc);
                }
                return mi;
            }
        }
    }
    if (!v2 || peer_id_disabled)
    {
        return multi_get_instance_udp_real(m, real);
    }
    return NULL;
}

struct multi_instance *
multi_get_create_instance_udp(struct multi_context *m, bool *floated, struct link_socket *sock)
{
    /* If the buffer is empty, the packet has no op code and can be neither
     * a (valid) data nor control packet */
    if (m->top.c2.buf.len <= 0)
    {
        return NULL;
    }

    const uint8_t *ptr = BPTR(&m->top.c2.buf);
    uint8_t op = ptr[0] >> P_OPCODE_SHIFT;

    struct mroute_addr real = { 0 };
    real.proto = sock->info.proto;

    if (!mroute_extract_openvpn_sockaddr(&real, &m->top.c2.from.dest, true))
    {
        return NULL;
    }

    struct multi_instance *mi = NULL;
    if (op == P_DATA_V1 || op == P_DATA_V2)
    {
        mi = multi_get_instance_udp_data(m, floated, &real, sock);
    }
    else
    {
        if (m->top.c2.buf.len < (int)SID_SIZE + 1)
        {
            /* control packets must be at least the opcode byte + session id
             * (8 byte) long, otherwise they are not valid packets */
            return NULL;
        }

        mi = multi_get_instance_udp_control(m);

        if (mi)
        {
            if (!link_socket_actual_match(&mi->context.c2.from, &m->top.c2.from))
            {
                struct gc_arena gc = gc_new();
                msg(D_TLS_ERRORS,
                    "TLS Error: Received control packet for %s from unexpected IP addr: %s",
                    multi_instance_string(mi, false, &gc),
                    print_link_socket_actual(&m->top.c2.from, &gc));
                gc_free(&gc);
                return NULL;
            }
        }
        else
        {
            /* we have no existing multi instance for this connection, control
             * packets can create a session. Data packets cannot */
            mi = handle_connection_attempt(m, sock, &real);
        }
    }

#ifndef ENABLE_SMALL
    if (check_debug_level(D_MULTI_DEBUG))
    {
        struct gc_arena gc = gc_new();
        const char *status = mi ? "[ok]" : "[failed]";

        dmsg(D_MULTI_DEBUG, "GET INST BY REAL/SID: %s %s", mroute_addr_print(&real, &gc), status);
        gc_free(&gc);
    }
#endif

    ASSERT(!(mi && mi->halt));
    return mi;
}

/*
 * Send a packet to UDP socket.
 */
static inline void
multi_process_outgoing_link(struct multi_context *m, const unsigned int mpp_flags)
{
    if (m->pending)
    {
        multi_io_send_link(m, m->pending, mpp_flags);
    }
}

/*
 * Process a UDP socket event.
 */
void
multi_process_io_udp(struct multi_context *m, struct link_socket *sock, unsigned int rwflags)
{
    const unsigned int mpp_flags = (MPP_PRE_SELECT | MPP_CLOSE_ON_SIGNAL);

    /* UDP port ready to accept write */
    if (rwflags & SOCKET_WRITE)
    {
        multi_process_outgoing_link(m, mpp_flags);
    }
    /* Incoming data on UDP port */
    else if (rwflags & SOCKET_READ)
    {
        read_incoming_link(&m->top, sock);
        if (!IS_SIG(&m->top))
        {
            multi_process_incoming_link(m, NULL, mpp_flags, sock);
        }
    }
}
