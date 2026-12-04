#! /usr/bin/env python3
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
import logging
from asyncio import Future
from base64 import standard_b64decode
from dataclasses import field, dataclass
from typing import Dict, Optional

from omi_server_protocol import OMIServerProtocol, ConnectedClient
from omi_tools import run_main, start_management_protocol, ConnectData
from omi_tools import openvpn_escape

# This implement a small demonstration of using the
# OpenVPN Access Server Management Interface (OMI)
# and a script that does various action on the client depending
# on the username the user connects with
# ensure that you have a proper certificate based authentication setup
# before using this script
# (e.g. https://github.com/openvpn/openvpn/blob/master/doc/man-sections/example-fingerprint.rst)

# usage:
# --management /path/to/omi_server_demo.py unix-script

# The main purpose of this script is to test/force certain client/server
# behaviour. As a test script this is done on the username but also serves
# as an example how to implement something similar for normal usage.
#
# if a username is prefixed with url it uses the old OPEN_URL method (e.g. urlrick)
#
# - fail: sends AUTH_FAILED
# - failn: sends AUTH_FAILED wiht \n
# - failtemp: sends AUTH_FAILED,TEMP:Go away for a while
# - failtemp42: sends AUTH_FAILED,TEMP and backoff for 42s
#     - failtempnr: sends AUTH_FAILED,TEMP and instructs to go the next remote
# - success: sends AUTH_SUCCESS
# - faildelay: sends AUTH_FAILED after 20s
# - successdelay: sends AUTH_SUCCESS after 20s
# - rick: sends you to a certain youtube site and auth you
# - openvpn: sends you to community.openvpn.net
# - totp: Does crtext based 2FA with secret "totpinsecuretotp"
# - google: sends you to https://www.google.com/search?q=hidden without any flags
# - googleext: sends you to https://www.google.com/search?q=external with external flags and WEBAUTH \
#         - dnssec: send only dnssec servers
# - nodns: no dns servers
# - dnssecfb: dns server with fallback to dns without dnnsec
# - dnsdhcp: dns options and dhcp_options
# - dnsport: dns server with custom port
# - failaccdpc1: auth failed message indicating that the client is missing dpc1 ACC support.
# - failaccdpc1user: auth failed message indicating that the client is missing dpc1 ACC support indicating a auth-token and user for reconnecting
#     - failaccflower: auth failed message indicating that the client is missing flower and power ACC support.
# - default: push DNS 8.8.8.8 and default route
# - notify: Gives the client a message to display to the user via notify protocol

# The hard-coded secret
totp_secret = "totpinsecuretotp"

logging.basicConfig()
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

try:
    import pyotp
except ImportError:
    logger.info("pyotp module not found. TOTP testing disabled")


@dataclass
class ServerDemoConnectedClient(ConnectedClient):
    # Remember the key-id that we authenticated
    authenticated_kid: int = -1
    env: Dict[str, str] = field(default_factory=dict)


class ServerDemoProtocol(OMIServerProtocol):
    def __init__(self, finish_future: Future, connect_data: ConnectData = None):
        super().__init__(finish_future, connect_data)
        self._connected_client_class = ServerDemoConnectedClient

    def client_event_ESTABLISHED(self, client: ServerDemoConnectedClient, kid: int, env: Dict, extra: str):
        print(f"CLient connected: {client}")

    def client_event_CONNECT(self, client: ServerDemoConnectedClient, kid: int, env: Dict, extra: str) -> None:
        print(f"Authenticating client {client.cid}, {kid}")
        client.authenticated_kid = kid
        client.env = env

        self.add_background_task(self.do_client_auth(client, kid))

    def client_event_REAUTH(self, client: ServerDemoConnectedClient, kid: int, env: dict, extra: str):
        print(f"Re-authenticating client {client}, {kid}")
        client.env = env
        _ = self.queue_command(f"client-auth-nt {client.cid} {kid}")


    async def deny_client(self, client: ServerDemoConnectedClient, kid: int, reason: str,
                          client_reason: Optional[str] = None) -> None:
        # Note, for this test script sending your real reason if you do not
        # specify a client reason is okay. In a real environment, this kind
        # of information is potentially bad

        if not client_reason:
            client_reason = reason
        client_deny = f'client-deny {client.cid} {kid} "{openvpn_escape(reason)}" "{openvpn_escape(client_reason)}"'
        await self.queue_command(client_deny)

    async def do_client_auth(self, client: ServerDemoConnectedClient, kid: int) -> None:
        username = client.env.get("username", "(empty username)")

        # success
        if username.startswith("url"):
            username = username[3:]
            method = "openurl"
            webauth = "OPEN_URL:"
        else:
            method = "webauth"
            webauth = "WEB_AUTH::"

        if username == 'fail' or 'UV_FAIL' in client.env:
            await self.deny_client(client, kid, "fail")
        elif username == 'failtemp':
            await self.deny_client(client, kid, "TEMP:Go away for a while")
        elif username == 'failn':
            await self.deny_client(client, kid, "Bonus new line for you!\n")
        elif username == 'failn2':
            await self.deny_client(client, kid, "Bonus new line for you!\nand another one\n")
        elif username == 'failtemp42':
            await self.deny_client(client, kid, "TEMP[backoff 42]:Go away for a 42s")
        elif username == 'failtempnr':
            await self.deny_client(client, kid, "TEMP[backoff 11,advance remote]:Annoy the next server!")
        elif username == 'failaccdpc1':
            await self.deny_client(client, kid,
                                   "ACC[protocol dpc1]: To connect to this server you need to upgrade to a client that supports the OpenVPN Inc device posture protocol, e.g. OpenVPN Connect version 1.2.3 or later")
        elif username == 'failaccflower':
            await self.deny_client(client, kid, "ACC[protocol flower power]: You need to embrace the flower power")
        elif username == 'failaccdpc1user':
            await self.deny_client(client, kid,
                                   "ACC[protocol flower power, user c3VjY2Vzcw==, pass MTIzNDU2Nzg=]: Please come back again  after you enabled dpc1")
        elif username == 'success':
            await self.send_client_auth(client, kid)
        elif username == 'faildelay':
            await asyncio.sleep(20)
            await self.deny_client(client, kid, "I thought 20s about it and rejected you after that time")
        elif username == 'successdelay':
            await asyncio.sleep(20)
            await self.send_client_auth(client, kid)
        elif username.startswith('totp'):
            timeout = 90
            extra = f"CR_TEXT:E,R:Please enter your TOTP code, {username}!"
            logger.info(f"The TOTP the client needs to provide is: {self.get_current_totp_code()}")
            await self.send_pending_auth(client, kid, extra, timeout)
        elif username == 'rick':
            await asyncio.sleep(3)
            await self.send_pending_auth(client, kid, webauth + "https://www.youtube.com/watch?v=dQw4w9WgXcQ")
            await asyncio.sleep(10)
            await self.deny_client(client, kid, "I got you")
        elif username == 'openvpn':
            await self.send_pending_auth(client, kid, webauth + "https://community.openvpn.net")
            await self.send_client_auth(client, kid)
        elif username == 'googleext':
            await self.send_pending_auth(client, kid, "WEB_AUTH:external:https://www.google.com/search?q=external")
            await asyncio.sleep(10)
            await self.send_client_auth(client, kid)
        elif username == 'google':
            await self.send_pending_auth(client, kid, "WEB_AUTH::https://www.google.com/search?q=external")
            await asyncio.sleep(10)
            await self.send_client_auth(client, kid)
        elif username == 'special':
            extra = f"CR_TEXT:E:This special username is known, doing nothing, really"
            await self.send_pending_auth(client, kid, extra)
        elif username in ['dnssec', 'nodns', 'dnssecfb', 'dnsdhcp', 'dnsport', 'default']:
            await asyncio.sleep(1)
            await self.send_client_auth(client, kid)
        elif username == "notify":
            await self.send_pending_auth(client, kid,
                                         "NOTIFY::Please wait for 23s to let the server think if it want to admit you")
            await asyncio.sleep(23)
            await self.send_client_auth(client, kid)
        else:
            await self.deny_client(client, kid,
                                   f"The username you used ({username}) is unknown, please pick one that I know")

    async def send_client_auth(self, client: ServerDemoConnectedClient, kid: int) -> None:
        username = client.env.get("username", "(empty username)")

        config = ""
        if username == 'dnssec':
            config += """
            push "dns server 7 address 8.8.8.8:53"
            push "dns server 7 dnssec yes"
            """
        elif username == 'nodns':
            pass
        elif username == 'dnssecfb':
            config += """
            push "dns server 7 address 8.8.8.8:53"
            push "dns server 7 dnssec yes"
            push "dns server 10 address 8.8.8.8"
            push "dns server 10 transport DoT"
            push "dns server 12 address 8.8.8.8"
            push "dns server 12 transport DoH"
            push "dns server 19 address 8.8.8.8:53"
            """
        elif username == 'dnsdhcp':
            config += """
            push "dns server 19 address 8.8.8.8:53"
            push "dhcp-options dns server 1.1.1.1"
            """
        elif username == 'dnsport':
            config += """
            push "dns server 20 address 8.8.8.8:5353"
            """
        elif username == 'default':
            config += """
            push "dns server 19 address 8.8.8.8:53"
            push "dhcp-options dns server 1.1.1.1"
            push "redirect-gateway def1"
            """

        if not config:
            await self.queue_command(f"client-auth-nt {client.cid} {kid}")
        else:
            await self.queue_command(f"client-auth {client.cid} {kid}\n{config}\nEND\n")

    async def send_pending_auth(self, client: ServerDemoConnectedClient, kid: int, extra: str,
                                timeout: int = 180) -> None:
        auth_pending_totp_cmd = f'client-pending-auth {client.cid} {kid} "{openvpn_escape(extra)}" {timeout}'
        await self.queue_command(auth_pending_totp_cmd)

    def client_event_CR_RESPONSE(self, client: ServerDemoConnectedClient, kid: int, env: Dict, extra: str) -> None:
        client.env = env
        self.add_background_task(self.client_crresponse(client, kid, extra))

    @staticmethod
    def get_current_totp_code() -> str:
        try:
            import pyotp
        except ImportError:
            return "pyotp not found"

        totp = pyotp.TOTP(totp_secret)
        return totp.now()

    async def client_crresponse(self, client: ServerDemoConnectedClient, kid: int, response: str) -> None:
        # Try importing the pyotp here to allow the script run without pyotp
        # installed
        try:
            import pyotp
        except ImportError:
            await self.deny_client(client, kid, "pytop module not found. Cannot do MFA testing")
            return

        try:
            response = standard_b64decode(response)
            response = response.decode().strip()
        except Exception as e:
            await self.deny_client(client, kid, f"Decoding totp response failed: {e}")
            return

        totp = pyotp.TOTP(totp_secret)

        logger.info(f"\nCR: expected totp '{totp.now()}', response was '{response}'\n")
        # Check if the code is valid (and also allow code +/-1)

        if totp.verify(response, valid_window=1):
            await self.send_client_auth(client, kid)
        else:
            await self.deny_client(client, kid, "TOTP verification failed")


async def main(connect_data: ConnectData):
    transport, protocol, finish_future = await start_management_protocol(connect_data, ServerDemoProtocol)

    management_version = await protocol.management_ready()
    logger.info(f"Management interface version: {management_version}")

    await protocol.enable_log()

    await protocol.set_bytecount_interval(5)

    await finish_future


if __name__ == '__main__':
    run_main(main)
