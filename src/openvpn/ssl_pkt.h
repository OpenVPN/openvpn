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

/**
 * @file
 * SSL control channel wrap/unwrap and decode functions.
 * This file (and its .c file) is designed to to be included in units/etc without
 * pulling in a lot of dependencies.
 */

#ifndef SSL_PKT_H
#define SSL_PKT_H

#include "buffer.h"
#include "ssl_backend.h"
#include "ssl_common.h"

/* packet opcode (high 5 bits) and key-id (low 3 bits) are combined in one byte */
#define P_KEY_ID_MASK  0x07
#define P_OPCODE_SHIFT 3

/* packet opcodes -- the V1 is intended to allow protocol changes in the future */
#define P_CONTROL_HARD_RESET_CLIENT_V1 1 /* initial key from client, forget previous state */
#define P_CONTROL_HARD_RESET_SERVER_V1 2 /* initial key from server, forget previous state */
#define P_CONTROL_SOFT_RESET_V1        3 /* new key, graceful transition from old to new key */
#define P_CONTROL_V1                   4 /* control channel packet (usually TLS ciphertext) */
#define P_ACK_V1                       5 /* acknowledgement for packets received */
#define P_DATA_V1                      6 /* data channel packet */
#define P_DATA_V2                      9 /* data channel packet with peer-id */

/* indicates key_method >= 2 */
#define P_CONTROL_HARD_RESET_CLIENT_V2 7 /* initial key from client, forget previous state */
#define P_CONTROL_HARD_RESET_SERVER_V2 8 /* initial key from server, forget previous state */

/* indicates key_method >= 2 and client-specific tls-crypt key */
#define P_CONTROL_HARD_RESET_CLIENT_V3 10 /* initial key from client, forget previous state */

/* Variant of P_CONTROL_V1 but with appended wrapped key
 * like P_CONTROL_HARD_RESET_CLIENT_V3 */
#define P_CONTROL_WKC_V1 11

/* Control channel packet carrying a TLV payload, e.g. a server probe. Framed
 * like P_CONTROL_V1 but without the fields of the reliability layer: a session
 * id and then the TLVs, with no message id and no ACK array. It is wrapped by
 * tls-auth or tls-crypt like any other control channel packet, and with
 * neither configured it travels unauthenticated, as they do. */
#define P_CONTROL_V2 12

/* Variant of P_CONTROL_V2 with the wrapped client key appended,
 * like P_CONTROL_WKC_V1 is to P_CONTROL_V1 */
#define P_CONTROL_WKC_V2 13

/**
 * Is a packet with opcode op carried by the reliable control channel?
 *
 * These opcodes are followed by an ACK array and a control message id, which
 * is what the reliable path reads once it is past the session id. An opcode
 * that is not one of them has something else there: P_CONTROL_V2 has its TLVs.
 * Handing such a packet to that path would read the first bytes of that
 * payload as an ACK count and a message id, and ACK or queue whatever it made
 * of them.
 *
 * The opcodes are listed rather than bounded by a range, so that defining one
 * does not silently add it to the set. Key method 1 is no longer supported, so
 * its two reset opcodes are not here, and the data channel opcodes are handled
 * before this is reached.
 */
static inline bool
opcode_is_reliable_control(int op)
{
    switch (op)
    {
        case P_CONTROL_SOFT_RESET_V1:
        case P_CONTROL_V1:
        case P_ACK_V1:
        case P_CONTROL_HARD_RESET_CLIENT_V2:
        case P_CONTROL_HARD_RESET_SERVER_V2:
        case P_CONTROL_HARD_RESET_CLIENT_V3:
        case P_CONTROL_WKC_V1:
            return true;

        default:
            return false;
    }
}

/*
 * Define number of buffers for send and receive in the reliability layer.
 */
#define TLS_RELIABLE_N_SEND_BUFFERS 6 /* also window size for reliability layer */
#define TLS_RELIABLE_N_REC_BUFFERS  12

/*
 * Used in --mode server mode to check tls-auth signature on initial
 * packets received from new clients.
 */
struct tls_auth_standalone
{
    struct tls_wrap_ctx tls_wrap;
    struct buffer workbuf;
    struct frame frame;
};

enum first_packet_verdict
{
    /** This packet is a valid reset packet from the peer (all but tls-crypt-v2) */
    VERDICT_VALID_RESET_V2,
    /** This is a valid v3 reset (tls-crypt-v2) */
    VERDICT_VALID_RESET_V3,
    /** This packet is a valid control packet from the peer */
    VERDICT_VALID_CONTROL_V1,
    /** This packet is a valid ACK control packet from the peer,
     * i.e. it has a valid session id hmac in it */
    VERDICT_VALID_ACK_V1,
    /** The packet is a valid control packet with appended wrapped client key */
    VERDICT_VALID_WKC_V1,
    /** This packet is a valid P_CONTROL_V2 message; what it carries is for
     * the caller to work out from its TLVs. */
    VERDICT_VALID_CONTROL_V2,
    /** the packet failed on of the various checks */
    VERDICT_INVALID
};

/**
 * struct that stores the temporary data for the tls lite decrypt
 * functions
 */
struct tls_pre_decrypt_state
{
    struct tls_wrap_ctx tls_wrap_tmp;
    struct buffer newbuf;
    struct session_id peer_session_id;
    struct session_id server_session_id;
};

void free_tls_pre_decrypt_state(struct tls_pre_decrypt_state *state);

/**
 * Inspect an incoming packet for which no VPN tunnel is active, and
 * determine whether a new VPN tunnel should be created.
 * @ingroup data_crypto
 *
 * This function receives the initial incoming packet from a client that
 * wishes to establish a new VPN tunnel, and determines the packet is a
 * valid initial packet.  It is only used when OpenVPN is running in
 * server mode.
 *
 * The tests performed by this function are whether the packet's opcode is
 * correct for establishing a new VPN tunnel, whether its key ID is 0, and
 * whether its size is not too large.  This function also performs the
 * initial HMAC firewall test, if configured to do so.
 *
 * The incoming packet and the local VPN tunnel state are not modified by
 * this function.  Its sole purpose is to inspect the packet and determine
 * whether a new VPN tunnel should be created.  If so, that new VPN tunnel
 * instance will handle processing of the packet.
 *
 * This function is only used in the UDP p2mp server code path
 *
 * @param[in] tas    The standalone TLS authentication setting structure for
 *     this process.
 * @param[out] state The state struct to store information in.
 * @param[in] from   The source address of the packet.
 * @param[in] buf    buffer structure containing the incoming packet.
 *
 * @return
 * @li True if the packet is valid and a new VPN tunnel should be created
 *     for this client.
 * @li False if the packet is not valid, did not pass the HMAC firewall
 *     test, or some other error occurred.
 */
enum first_packet_verdict tls_pre_decrypt_lite(const struct tls_auth_standalone *tas,
                                               struct tls_pre_decrypt_state *state,
                                               const struct link_socket_actual *from,
                                               const struct buffer *buf);

/**
 * Calculates the HMAC based server session id based on a client session id
 * and socket addr.
 *
 * @param client_sid    session id of the client
 * @param from          link_socket from the client
 * @param key           the siphash key to use for the calculation
 * @param handwindow    the quantisation of the current time
 * @param offset        offset to 'now' to use
 * @return              the expected server session id
 */
struct session_id calculate_session_id_hmac(struct session_id client_sid,
                                            const struct openvpn_sockaddr *from,
                                            const uint8_t *key,
                                            int handwindow, int offset);

/**
 * Checks if a control packet has a correct HMAC server session id
 *
 * This will also consider packets that have a packet id higher
 * than 1 or ack packets higher than 1 to be invalid as they are
 * not part of the initial three way handshake of OpenVPN and should
 * not create a new connection.
 *
 * @param state         session information
 * @param from          link_socket from the client
 * @param key           the siphash key to use for the calculation
 * @param handwindow    the quantisation of the current time
 * @param pkt_is_ack    the packet being checked is a P_ACK_V1
 * @return              the expected server session id
 */
bool check_session_hmac_and_pkt_id(struct tls_pre_decrypt_state *state, const struct openvpn_sockaddr *from,
                                   const uint8_t *key, int handwindow, bool pkt_is_ack);

/**
 * Write a control channel packet: add the ACKs, the opcode and session id
 * header and the tls-auth/tls-crypt wrapping to \c payload.
 *
 * @param session           the TLS session the packet belongs to
 * @param ks                the key state the packet belongs to
 * @param payload           the packet payload. Its data is left
 *                          unchanged, but the space around it in its
 *                          buffer is used to build the packet.
 * @param out               buffer the finished packet is written to, at
 *                          the offset it was built at. It must be owned
 *                          by the caller, not share memory with \c payload
 *                          or the tls_wrap work buffers, and have room for
 *                          the packet at that offset (a buffer of
 *                          BUF_SIZE() of the session's frame does).
 * @param to_link_addr      set to the address the packet is sent to
 * @param opcode            opcode of the packet
 * @param max_ack           maximum number of ACKs to add
 * @param prepend_ack       add the ACKs in front of the payload instead
 *                          of writing them into it
 */
void write_control_auth(struct tls_session *session, struct key_state *ks,
                        const struct buffer *payload, struct buffer *out,
                        struct link_socket_actual **to_link_addr, int opcode, int max_ack,
                        bool prepend_ack);


/**
 * Read a control channel authentication record.
 * @param buf               buffer that holds the incoming packet
 * @param ctx               control channel security context
 * @param from              incoming link socket address
 * @param opt               tls options struct for the session
 * @return                  if the packet was successfully processed
 */
bool read_control_auth(struct buffer *buf, struct tls_wrap_ctx *ctx,
                       const struct link_socket_actual *from, const struct tls_options *opt);


/**
 * This function creates a reset packet using the information
 * from the tls pre decrypt state.
 *
 */
struct buffer tls_reset_standalone(struct tls_wrap_ctx *ctx, const struct tls_auth_standalone *tas,
                                   const struct session_id *own_sid,
                                   const struct session_id *remote_sid,
                                   uint8_t header, bool request_resend_wkc);


/**
 * Wrap an already-built TLV payload into a standalone P_CONTROL_V2 packet, to
 * be sent without a session: it prepends the opcode and own_sid and applies
 * the same tls-auth/tls-crypt wrapping as any other control channel packet,
 * but writes none of the reliability layer's fields, which P_CONTROL_V2 does
 * not have. It is to a P_CONTROL_V2 message what tls_reset_standalone() is to
 * a reset; the probe reply is its first caller.
 *
 * @param ctx       tls wrapping context, from the pre-decrypt state
 * @param tas       standalone auth context, providing the work buffer
 * @param own_sid   the session id to send as ours
 * @param payload   the TLVs to wrap
 * @return          the wrapped packet, ready to send
 */
struct buffer tls_wrap_control_v2_standalone(struct tls_wrap_ctx *ctx,
                                             const struct tls_auth_standalone *tas,
                                             const struct session_id *own_sid,
                                             const struct buffer *payload);

struct probe_reply;

/**
 * Read the probe reply from a received datagram: a P_CONTROL_V2 packet holding
 * one. Which probe it answers, by request_id and source address and port, is
 * for the caller to check.
 *
 * @param packet   the datagram; consumed as it is read
 * @param reply    filled with the probe reply on success
 * @return true if the datagram is a well-formed probe reply
 */
bool probe_reply_from_packet(struct buffer *packet, struct probe_reply *reply);


/**
 * Extracts a control channel message from buf and adjusts the size of
 * buf after the message has been extracted
 * @param buf   The buffer the message should be extracted from
 * @param gc    gc_arena to be used for the returned buffer and displaying
 *              diagnostic messages
 * @return      A buffer with a control channel message or a buffer with
 *              with length 0 if there is no message or the message has
 *              invalid characters.
 */
struct buffer extract_command_buffer(struct buffer *buf, struct gc_arena *gc);

static inline const char *
packet_opcode_name(int op)
{
    switch (op)
    {
        case P_CONTROL_HARD_RESET_CLIENT_V1:
            return "P_CONTROL_HARD_RESET_CLIENT_V1";

        case P_CONTROL_HARD_RESET_SERVER_V1:
            return "P_CONTROL_HARD_RESET_SERVER_V1";

        case P_CONTROL_HARD_RESET_CLIENT_V2:
            return "P_CONTROL_HARD_RESET_CLIENT_V2";

        case P_CONTROL_HARD_RESET_SERVER_V2:
            return "P_CONTROL_HARD_RESET_SERVER_V2";

        case P_CONTROL_HARD_RESET_CLIENT_V3:
            return "P_CONTROL_HARD_RESET_CLIENT_V3";

        case P_CONTROL_SOFT_RESET_V1:
            return "P_CONTROL_SOFT_RESET_V1";

        case P_CONTROL_V1:
            return "P_CONTROL_V1";

        case P_CONTROL_WKC_V1:
            return "P_CONTROL_WKC_V1";

        case P_CONTROL_V2:
            return "P_CONTROL_V2";

        case P_CONTROL_WKC_V2:
            return "P_CONTROL_WKC_V2";

        case P_ACK_V1:
            return "P_ACK_V1";

        case P_DATA_V1:
            return "P_DATA_V1";

        case P_DATA_V2:
            return "P_DATA_V2";

        default:
            return "P_???";
    }
}

/**
 * Determines if the current session should use the renegotiation tls wrap
 * struct instead the normal one and returns it.
 *
 * @param session
 * @param key_id    key_id of the received/or to be send packet
 * @return
 */
static inline struct tls_wrap_ctx *
tls_session_get_tls_wrap(struct tls_session *session, int key_id)
{
    /* OpenVPN has the hardcoded assumption in its protocol that
     * key-id 0 is always first session and renegotiations use key-id
     * 1 to 7 and wrap around to 1 after that. So key-id > 0 is equivalent
     * to "this is a renegotiation"
     */
    if (key_id > 0 && session->tls_wrap_reneg.mode == TLS_WRAP_CRYPT)
    {
        return &session->tls_wrap_reneg;
    }
    else
    {
        return &session->tls_wrap;
    }
}

/* initial packet id (instead of 0) that indicates that the peer supports
 * early protocol negotiation. This will make the packet id turn a bit faster
 * but the network time part of the packet id takes care of that. And
 * this is also a rather theoretical scenario as it still needs more than
 * 2^31 control channel packets to happen */
#define EARLY_NEG_MASK  0xff000000
#define EARLY_NEG_START 0x0f000000


/* Early negotiation: clients that announce support for it parse the payload of
 * the reset packets as TLVs (see control_msg.h). Flags carried in the value of
 * the TLV_TYPE_EARLY_NEG_FLAGS TLV: */
#define EARLY_NEG_FLAG_RESEND_WKC 0x0001
#endif /* ifndef SSL_PKT_H */
