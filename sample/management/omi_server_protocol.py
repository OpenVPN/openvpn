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
from dataclasses import dataclass, field
from typing import List, Tuple, Dict, Optional

from omi import OmiProtocol, ConnectionProperties, OmiCommandResult

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


@dataclass
class ConnectedClient:
    """This represents a connected client instance."""
    cid: int
    bytes_sent: int = 0
    bytes_received: int = 0
    _partial_acc_msg: bytes = b""
    _protocol_acc_msg: str = ""
    _kid_acc_msg: int = -1
    _acc_fragment_length: int = 980
    acc_negotiated_protocols: List[str] = field(default_factory=list)


class OMIServerProtocol(OmiProtocol):
    """
    This class implement common method for the OMI when OpenVPN is running
    as a server. These are mainly helper function and functionality that
    is only available/useful for OpenVPN running as a server
    """

    # Connected client class, can be overridden by subclasses to store
    # more information about the connected client
    _connected_client_class = ConnectedClient

    def __init__(self, finish_future: Future, connect_data: ConnectionProperties):
        super().__init__(finish_future, connect_data)
        self._reset_pending_client_event()
        self._connected_clients: Dict = {}

    def _reset_pending_client_event(self) -> None:
        self._pending_client_event: str = ""
        self._pending_client_event_cid: int = -1
        self._pending_client_event_kid: int = -1
        self._pending_client_event_extra_args: str = None
        self._client_env: Dict = {}

    def recv_notify_CLIENT(self, args: str) -> None:
        event, args = args.split(",", 1)

        if event == "ENV":
            if args == "END":
                # Client environment is finished, trigger previous client
                # event that contained an ENV
                self._trigger_client_event(self._pending_client_event, self._pending_client_event_cid,
                                           self._pending_client_event_kid, self._client_env,
                                           self._pending_client_event_extra_args)
                self._reset_pending_client_event()
            else:
                key, value = args.split("=", 1)
                self._client_env[key] = value

        elif event in ("ESTABLISHED", "DISCONNECT"):
            # This event is followed by a client environment. Wait for
            # the client environment to be completed before triggering the event
            cid = int(args)

            self._pending_client_event = event
            self._pending_client_event_cid = int(cid)
            self._pending_client_event_kid = None
            if event == "ESTABLISHED":
                self._add_client(cid)

        elif event in ("CONNECT", "REAUTH"):
            # This event is similar to other event but also carries the key-id
            cid, kid = args.split(",", 1)
            cid, kid = int(cid), int(kid)
            self._add_client(cid)

            self._pending_client_event = event
            self._pending_client_event_cid = int(cid)
            self._pending_client_event_kid = int(kid)
        elif event == "CR_RESPONSE":
            # This event is similar to CONNECT and REAUTH but has an extra
            # parameter with the crtext response
            cid, kid, response = args.split(",", 2)
            cid, kid = int(cid), int(kid)

            self._pending_client_event = event
            self._pending_client_event_cid = int(cid)
            self._pending_client_event_kid = int(kid)
            self._pending_client_event_extra_args = response
        elif event == "ACC":
            cid, kid, acc_args = args.split(",", 2)
            self._trigger_client_event(event, int(cid), int(kid), None, acc_args)
        elif event == "ADDRESS":
            # >CLIENT:ADDRESS,{CID},{ADDR},{PRI}
            cid, extra = args.split(",", 1)
            self._trigger_client_event(event, int(cid), -1, None, extra)
        else:
            logger.info(f"Client event {event} not handled. (message: {args!r})")

    def client_event_ACC(self, client: ConnectedClient, kid: int, env: Dict, extra: str) -> None:
        protocol, fragment, b64msg = extra.split(",", 2)

        if client._partial_acc_msg and client._protocol_acc_msg != protocol:
            logger.error(f"Recieved ACC message with protocol {protocol} before "
                         f"previous ACC message with protocol {client._protocol_acc_msg} was complete")
            client._partial_acc_msg = b""

        if client._partial_acc_msg and client._kid_acc_msg != kid:
            logger.error(f"Recieved ACC message with different key id {kid} before "
                         f"previous ACC message with key id {client._kid_acc_msg} "
                         f"was complete. This is currently not handled")
            client._partial_acc_msg = b""

        try:
            msg = base64.decodebytes(b64msg.encode())
            client._partial_acc_msg += msg
            client._protocol_acc_msg = protocol
            client._kid_acc_msg = kid

            # Message is not yet complete. Wait for more fragments.
            if fragment != "0":
                return

            handler_name = f"receive_acc_client_{protocol}"
            if not self.dispatch_to_handler(handler_name, client, kid, client._partial_acc_msg):
                logger.info(f"Received unhandled ACC protocol: {protocol}, handler {handler_name} not found")

            client._partial_acc_msg = b""
            client._protocol_acc_msg = protocol

        except Exception as e:
            logger.error(f"Error parsing ACC message from client: {e}", exc_info=True)

        client._partial_acc_msg = b""

    def recv_notify_BYTECOUNT_CLI(self, args: str) -> None:
        cid, bytes_received, bytes_sent = args.split(",", 2)

        client = self._connected_clients.get(int(cid))
        if client:
            client.bytes_sent = int(bytes_sent)
            client.bytes_received = int(bytes_received)

    def _trigger_client_event(self, event: str, cid: int, kid: int, env: Optional[Dict], extra):
        client = self._connected_clients.get(cid, None)

        # Remember ACC protocol options if present
        if event == "CONNECT" and "acc_protocols" in env:
            client.acc_negotiated_protocols = [p.strip() for p in env["acc_protocols"].split(":")]
            client._acc_fragment_length = int(env['acc_message_len'])

        handler_name = f"client_event_{event}"
        if not self.dispatch_to_handler(handler_name, client, kid, env, extra):
            logger.info(f"Client event {event} not handled. Method {handler_name} does not exist.")

    def _add_client(self, cid: int) -> None:
        if not cid in self._connected_clients:
            self._connected_clients[cid] = self._connected_client_class(cid=cid)

    def _remove_client(self, cid: int) -> bool:
        if cid in self._connected_clients:
            del self._connected_clients[cid]
            return True
        else:
            return False

    async def get_client_status(self) -> OmiCommandResult:
        cmd_result = self.queue_command("status 3")
        return await cmd_result

    async def send_acc_msg(self, client: ConnectedClient, kid: int, protocol: str, msg: bytes) -> None:
        """
        Sends out an ACC to the client.
        """
        if protocol not in client.acc_negotiated_protocols:
            logger.error(f"Error: trying to send ACC message with protocol"
                         f" {protocol} is not in the negotiated list of "
                         f"protocols ({client.acc_negotiated_protocols})")
            return

        # See init.c for the explanation for the length
        max_header_size = len("ACC,") + len(protocol) + 1 + 4 + 1 + 2 + 1

        # calculate fragment size with base64 encoding
        fragment_length = client._acc_fragment_length * 6 // 8 - max_header_size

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

            commands.append(f"client-acc-msg {client.cid} {kid}\n{protocol}\n{flags}\n{b64msg}\nEND")

        cmd_futures = []
        for command in commands:
            cmd_futures.append(self.queue_command(command))

        cmd_results: Tuple[OmiCommandResult] = await asyncio.gather(*cmd_futures)
        for cmd_result in cmd_results:
            if cmd_result.error:
                logger.error(f"Error: sending ACC message failed: {cmd_result}")

    def client_event_DISCONNECT(self, client: ConnectedClient, kid: int, _env: dict, _extra: str):
        self._remove_client(client.cid)
