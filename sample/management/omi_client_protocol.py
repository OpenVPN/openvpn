#!/usr/bin/env python3
# Copyright (c) 2026 OpenVPN Inc <sales@openvpn.net>
# Copyright (c) 2026 Arne Schwabe <arne@rfc2549.org>
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
import asyncio
import base64
import logging
from asyncio import Future
from typing import Tuple

from omi import OmiProtocol, OmiCommandResult, ConnectionProperties

logger = logging.getLogger(__name__)


class OMIClientProtocol(OmiProtocol):
    """
    Implement the management protocol for the client
    """

    def __init__(self, finish_future: Future, connect_data: ConnectionProperties):
        super().__init__(finish_future=finish_future, connect_data=connect_data)
        self._partial_acc_msg = b""
        self._protocol_acc_msg = ""
        self._acc_fragment_length = 980
        self._acc_negotiated_protocols = []

    async def send_acc_msg(self, protocol: str, msg: bytes):
        """
        Sends out an ACC to the server using the specified ACC message length
        :param protocol:
        :param msg:
        :param fragment_length:
        :return:
        """
        if protocol not in self._acc_negotiated_protocols:
            logger.error(f"Error: trying to send ACC message with protocol "
                         f"{protocol} is not in the negotiated list of "
                         f"protocols ({self._acc_negotiated_protocols})")
            return

        # See init.c for the explanation for the length calculation
        max_header_size = len("ACC,") + len(protocol) + 1 + 4 + 1 + 2 + 1

        # calculate fragment size with base64 encoding
        fragment_length = self._acc_fragment_length * 6 // 8 - max_header_size

        commands = []
        for part_start in range(0, len(msg), fragment_length):

            msg_part = msg[part_start:part_start + fragment_length]
            # This creates a multiline base64 message but that is what
            # we want for the management interface to have a not overlong
            # lines
            b64msg = base64.encodebytes(msg_part).decode()

            flags = "6"
            if part_start + fragment_length < len(msg):
                flags += "F"

            commands.append(f"acc-msg\n{protocol}\n{flags}\n{b64msg}\nEND")

        cmd_futures = []
        for command in commands:
            cmd_futures.append(self.queue_command(command))

        cmd_results: Tuple[OmiCommandResult] = await asyncio.gather(*cmd_futures)

        for cmd_result in cmd_results:
            if cmd_result.error:
                logger.error(f"Error: sending ACC message failed: {cmd_result}")

    def recv_notify_ACC_PROTOCOLS(self, args: str):
        params = args.split(",")
        acc_params = {}

        for p in params:
            k, v = p.split("=", 1)
            acc_params[k.strip()] = v.strip()

        self._acc_negotiated_protocols = acc_params['protocols'].split(":")

        self._acc_fragment_length = int(acc_params['message_len'])

    def recv_notify_ACC(self, args: str):
        protocol, fragment, b64msg = args.split(",", 2)

        if self._partial_acc_msg and self._protocol_acc_msg != protocol:
            logger.error(f"Received ACC message with protocol {protocol} before "
                         f"previous ACC message with protocol {self._protocol_acc_msg} was complete")
            self._partial_acc_msg = b""

        try:
            msg = base64.decodebytes(b64msg.encode())
            self._partial_acc_msg += msg
            self._protocol_acc_msg = protocol
        except Exception as e:
            logger.error(f"Error parsing ACC message: {e}", exc_info=True)
            self._partial_acc_msg = b""
            return

        fragmented = fragment != "0"
        logger.debug(
            f"Received ACC message (fragment {fragmented}, protocol {protocol!r}), with payload {msg.decode()!r}")

        # Message is not yet complete. Wait for more fragments.
        if fragmented:
            return

        if not self.dispatch_to_handler(f"receive_acc_{protocol}", self._partial_acc_msg):
            logger.info(f"Received unhandled ACC protocol: {protocol}")

        self._partial_acc_msg = b""
        self._protocol_acc_msg = ""
