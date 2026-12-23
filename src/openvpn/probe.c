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

#include "probe.h"
#include "control_msg.h"
#include "integer.h"
#include "socket_util.h"

bool
probe_request_write(struct buffer *buf, const struct probe_request *r)
{
    return ctrl_msg_tlv_write_header(buf, TLV_TYPE_PROBE_REQUEST, false, PROBE_REQUEST_LEN)
           && buf_write_u64(buf, r->request_id) && buf_write_u64(buf, r->timestamp)
           && buf_write_u32(buf, r->flags);
}

bool
probe_request_read(struct buffer *buf, struct probe_request *r)
{
    /* One bounds check covers the whole value: every field read below then fits
     * by construction, PROBE_REQUEST_LEN being the sum of their sizes, so none
     * of them needs its own error handling. Trailing bytes this version does
     * not understand are simply left unread. */
    if (buf_len(buf) < PROBE_REQUEST_LEN)
    {
        return false;
    }
    r->request_id = buf_read_u64(buf, NULL);
    r->timestamp = buf_read_u64(buf, NULL);
    r->flags = buf_read_u32(buf, NULL);
    return true;
}

bool
probe_reply_write(struct buffer *buf, const struct probe_reply *r)
{
    return ctrl_msg_tlv_write_header(buf, TLV_TYPE_PROBE_REPLY, false, PROBE_REPLY_LEN)
           && buf_write_u64(buf, r->request_id) && buf_write_u16(buf, r->priority)
           && buf_write_u16(buf, r->weight) && buf_write_u16(buf, r->max_latency_diff)
           && buf_write_u16(buf, r->connect_lifetime) && buf_write_u16(buf, r->flags);
}

bool
probe_reply_read(struct buffer *buf, struct probe_reply *r)
{
    /* One bounds check for the whole value, as in probe_request_read(). */
    if (buf_len(buf) < PROBE_REPLY_LEN)
    {
        return false;
    }
    r->request_id = buf_read_u64(buf, NULL);
    r->priority = (uint16_t)buf_read_u16(buf);
    r->weight = (uint16_t)buf_read_u16(buf);
    r->max_latency_diff = (uint16_t)buf_read_u16(buf);
    r->connect_lifetime = (uint16_t)buf_read_u16(buf);
    r->flags = (uint16_t)buf_read_u16(buf);

    /* The other addresses of the remote cannot be both the same server and
     * distinct ones. And LIFETIME_SHARED extends the connect_lifetime to those
     * other addresses, which says nothing unless ADDRS_EQUAL has declared them
     * the same server to begin with. */
    if ((r->flags & PROBE_REPLY_FLAG_ADDRS_EQUAL) && (r->flags & PROBE_REPLY_FLAG_PROBE_MORE))
    {
        return false;
    }
    if ((r->flags & PROBE_REPLY_FLAG_LIFETIME_SHARED) && !(r->flags & PROBE_REPLY_FLAG_ADDRS_EQUAL))
    {
        return false;
    }
    return true;
}

/* Walk the TLVs of a received message and return the value of the one of
 * wanted_type. Both probe TLVs may appear only once in a CONTROL_V2 message --
 * the specification says so for the request to rule out amplification, and for
 * the reply because it answers a single request -- so a second one rejects the
 * message, as does any TLV we do not understand that is not marked optional,
 * wherever it sits. Hence the whole sequence is walked even once the wanted
 * TLV has been found.
 *
 * These are rules of the probe messages, not of the TLV framing: the
 * specification allows repeats of a type unless that type forbids them, so a
 * message whose TLVs do not is parsed with ctrl_msg_tlv_next() directly.
 */
static bool
probe_tlv_find(struct buffer *payload, uint16_t wanted_type, struct buffer *value)
{
    bool found = false;
    while (BLEN(payload) > 0)
    {
        struct ctrl_msg_tlv_header hdr;
        struct buffer v;
        if (!ctrl_msg_tlv_next(payload, &hdr, &v))
        {
            return false;
        }
        if (hdr.type == wanted_type)
        {
            if (found)
            {
                return false;
            }
            *value = v;
            found = true;
        }
        else if (!hdr.optional)
        {
            /* The optional flag is only consulted here, for a type we did not
             * ask for: it says whether a TLV may be ignored when its type is
             * not understood, so it carries nothing for wanted_type. */
            return false;
        }
    }
    return found;
}

bool
probe_request_find(struct buffer *payload, struct probe_request *req)
{
    struct buffer value = { 0 };
    return probe_tlv_find(payload, TLV_TYPE_PROBE_REQUEST, &value)
           && probe_request_read(&value, req);
}

bool
probe_reply_find(struct buffer *payload, struct probe_reply *reply)
{
    struct buffer value = { 0 };
    return probe_tlv_find(payload, TLV_TYPE_PROBE_REPLY, &value)
           && probe_reply_read(&value, reply);
}

bool
probe_timestamp_in_window(uint64_t probe_ts, uint64_t now_secs, uint64_t window_secs)
{
    /* both clocks are unsigned and either may be ahead, so subtract the
     * smaller from the larger rather than letting the difference wrap */
    uint64_t diff = (now_secs > probe_ts) ? (now_secs - probe_ts) : (probe_ts - now_secs);
    return diff <= window_secs;
}

bool
probe_reply_answers(const struct probe_reply *reply, const struct openvpn_sockaddr *from,
                    uint64_t request_id, const struct openvpn_sockaddr *dest)
{
    return reply->request_id == request_id && addr_port_match(from, dest);
}

enum probe_verdict
probe_request_check(struct buffer *payload, uint64_t now_secs, uint64_t window_secs,
                    struct probe_request *req)
{
    if (!probe_request_find(payload, req))
    {
        return PROBE_INVALID;
    }
    return probe_timestamp_in_window(req->timestamp, now_secs, window_secs) ? PROBE_OK : PROBE_STALE;
}

/* Base ordering: responders before non-responders, then by priority (lower
 * first), then by RTT (lower first), then by original index for determinism.
 * This groups responders into priority runs pre-sorted by RTT, which the
 * candidate-band step below relies on (run[0] is the fastest in its group). */
static int
probe_result_compare(const void *a, const void *b)
{
    const struct probe_result *ra = a;
    const struct probe_result *rb = b;

    if (ra->responded && rb->responded)
    {
        /* both answered: lowest priority first, then lowest RTT */
        if (ra->reply.priority != rb->reply.priority)
        {
            return ra->reply.priority < rb->reply.priority ? -1 : 1;
        }
        if (ra->rtt_ms != rb->rtt_ms)
        {
            return ra->rtt_ms < rb->rtt_ms ? -1 : 1;
        }
    }
    else if (ra->responded)
    {
        return -1; /* only a answered: it ranks first */
    }
    else if (rb->responded)
    {
        return 1; /* only b answered */
    }

    /* neither answered, or all keys equal: keep the configured order */
    return ra->index - rb->index;
}

/* The candidate-band margin (ms) of an RTT-sorted priority run[0..m): the
 * client's own setting when it has one, else the max_latency_diff of the
 * fastest target. When several tie for the fastest, the smallest of their
 * values applies, so the band does not depend on the configured order. */
static unsigned int
probe_effective_margin(const struct probe_result *run, int m, int client_margin)
{
    if (client_margin >= 0)
    {
        return (unsigned int)client_margin;
    }
    unsigned int margin = run[0].reply.max_latency_diff;
    for (int k = 1; k < m && run[k].rtt_ms == run[0].rtt_ms; k++)
    {
        margin = min_uint(margin, run[k].reply.max_latency_diff);
    }
    return margin;
}

/* Reorder cand[0..nc) into weighted-random order by reply.weight, as in the
 * "probe request and probe reply" section of the OpenVPN wire protocol spec:
 * each position is filled by a remaining entry chosen with probability
 * proportional to its weight, and the weight-0 entries come last in their
 * current (RTT-sorted) order. */
static void
probe_weighted_order(struct probe_result *cand, int nc, int64_t (*rng)(void))
{
    for (int pos = 0; pos < nc; pos++)
    {
        int64_t sum = 0;
        for (int k = pos; k < nc; k++)
        {
            sum += cand[k].reply.weight;
        }
        int chosen = pos;
        if (sum > 0)
        {
            int64_t r = rng() % sum;
            int64_t acc = 0;
            for (int k = pos; k < nc; k++)
            {
                acc += cand[k].reply.weight;
                if (acc > r)
                {
                    chosen = k;
                    break;
                }
            }
        }
        /* Move the chosen entry to pos, keeping the rest in RTT order (the
         * selected entry is removed from the list, not swapped). */
        struct probe_result sel = cand[chosen];
        for (int k = chosen; k > pos; k--)
        {
            cand[k] = cand[k - 1];
        }
        cand[pos] = sel;
    }
}

/* Reorder one priority run (run[0..m), already RTT-sorted) in place: the
 * candidates compete on weight, the rest keep their RTT order behind them. */
static void
probe_order_priority_run(struct probe_result *run, int m, int client_margin, int64_t (*rng)(void))
{
    if (m <= 1)
    {
        return;
    }

    /* run is RTT-sorted, so the candidates are exactly its prefix; the band is
     * inclusive, so the fastest is always one. */
    const unsigned int margin = probe_effective_margin(run, m, client_margin);
    int nc = 0;
    while (nc < m && run[nc].rtt_ms - run[0].rtt_ms <= margin)
    {
        nc++;
    }

    probe_weighted_order(run, nc, rng);
}

void
probe_rank_results(struct probe_result *results, int n, int client_margin, int64_t (*rng)(void))
{
    if (n <= 1)
    {
        return;
    }

    /* Base order: responders first, grouped by priority, RTT-sorted within. */
    qsort(results, (size_t)n, sizeof(*results), probe_result_compare);

    /* Reorder each priority run of responders by candidate-band + weight. */
    int i = 0;
    while (i < n && results[i].responded)
    {
        int j = i;
        while (j < n && results[j].responded
               && results[j].reply.priority == results[i].reply.priority)
        {
            j++;
        }
        probe_order_priority_run(results + i, j - i, client_margin, rng);
        i = j;
    }
}
