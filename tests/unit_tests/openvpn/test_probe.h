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

#ifndef TEST_PROBE_H
#define TEST_PROBE_H

void test_probe_request_roundtrip(void **state);

void test_probe_request_wire_format(void **state);

void test_probe_reply_roundtrip(void **state);

void test_probe_reply_wire_format(void **state);

void test_probe_request_forward_compat(void **state);

void test_probe_request_too_short(void **state);

void test_probe_reply_too_short(void **state);

void test_probe_reply_flags_contradict(void **state);

void test_probe_find_value_truncated(void **state);

void test_probe_find_trailing_bytes(void **state);

void test_probe_find_skips_optional_after_wanted(void **state);


void test_probe_find_rejects_duplicate(void **state);

void test_probe_find_empty_payload(void **state);

void test_probe_request_find(void **state);

void test_probe_request_find_skips_unknown(void **state);

void test_probe_request_find_rejects_unknown_mandatory(void **state);

void test_probe_request_find_missing(void **state);

void test_probe_request_find_reply_tlv(void **state);

void test_probe_timestamp_in_window(void **state);

void test_probe_request_check_valid(void **state);

void test_probe_request_check_stale(void **state);

void test_probe_request_check_no_request(void **state);

void test_probe_reply_find(void **state);

void test_probe_reply_find_skips_unknown(void **state);

void test_probe_reply_find_rejects_unknown_mandatory(void **state);

void test_probe_reply_find_missing(void **state);

void test_probe_reply_find_request_tlv(void **state);

void test_probe_reply_answers(void **state);

void test_probe_reply_answers_v6(void **state);

void test_rank_responder_before_nonresponder(void **state);

void test_rank_by_priority(void **state);

void test_rank_candidate_band(void **state);

void test_rank_advertised_margin(void **state);

void test_rank_client_margin_overrides_advertised(void **state);

void test_rank_advertised_zero_margin(void **state);

void test_rank_slower_servers_margin_has_no_effect(void **state);

void test_rank_zero_margin_weights_ties(void **state);

void test_rank_margin_boundary_is_inclusive(void **state);

void test_rank_weighted_selection(void **state);

void test_rank_weighted_keeps_rtt_order_of_rest(void **state);

void test_rank_tied_fastest_smallest_margin(void **state);

void test_rank_nonresponders_last(void **state);

#endif
