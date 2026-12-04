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

# This is an example implementation in python and asyncio to drive OpenVPN's
# management interface (OMI). The permissive license allows you to use this
# code in other projects.

"""
Implementation of the OpenVPN management interface (OMI) protocol.

This implements the generic part of the OMI protocol that is common
to both client and server.
"""
import asyncio
import inspect
import logging
import re
from asyncio import Future, Event, Task, Queue
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from typing import override, List, Optional, Awaitable, Coroutine

OMI_PASSWORD_PROMPT = b"ENTER PASSWORD:"

logger = logging.getLogger(__name__)

@dataclass
class OmiCommandResult:
    command: str
    result: List[str]
    error: bool
    status_text: str


@dataclass
class OmiSendCommand:
    command: str
    result: Future[OmiCommandResult]


@dataclass
class ConnectionProperties:
    """
    Properties for connecting to the management interface.
    """
    password: Optional[str]


class OmiProtocol(asyncio.Protocol):
    def __init__(self, finish_future: Future, connect_data: ConnectionProperties):
        super().__init__()
        self._connect_data: ConnectionProperties = connect_data

        self.bytes_received: int = 0
        self.bytes_sent: int = 0
        self.version: int = -1
        self.recv_buffer: bytes = b""
        self.finish_future: Future = finish_future
        self.transport: Optional[asyncio.Transport] = None

        # Event to allow waiting for status of the underlying socket
        # to become available for writing
        self._can_send: Event = asyncio.Event()
        self._can_send.clear()

        # Event to track when the management interface is ready to receive
        # commands from us
        self._management_ready: Event = asyncio.Event()
        self._management_ready.clear()
        self._response = []

        self._response_ready: Event = asyncio.Event()
        self._response_ready.clear()

        self._send_queue: Queue = asyncio.Queue()
        self._send_task: Task = asyncio.create_task(self._send_loop())

        self.running_tasks = set()


    @override
    def eof_received(self) -> None:
        logger.info('EOF received. Shutting down.')
        self._stop()

    @override
    def connection_lost(self, exc: Exception | None) -> None:
        if exc:
            logger.warning(f'Connection lost ({exc}). Shutting down.')
        else:
            logger.warning(f'Connection lost. Shutting down.')
        self._stop()

    def _stop(self) -> None:
        if not self.finish_future.done():
            # If we are disconnected or stop, there is no sense trying
            # to still send commands to the management interface
            self._send_task.cancel()
            self.finish_future.set_result(True)

    async def _send_loop(self) -> None:
        while True:
            command: OmiSendCommand = await self._send_queue.get()
            await self._can_send.wait()
            self.send_line(command.command)

            response: List[str] = []
            response_complete = False

            # This is a bit brittle as it will loop forever if not getting a
            # line that starts with ERROR or SUCCESS. With a normal OpenVPN
            # daemon that speak the correct protocol this should not be a
            # problem
            while not response_complete:
                await self._response_ready.wait()

                line = self._response.pop(0)
                response.append(line)

                if not self._response:
                    self._response_ready.clear()

                lastline = response[-1]
                if lastline.startswith('ERROR: '):
                    error = True
                    response_complete = True
                    _, status_text = lastline.split(": ", 1)

                elif lastline.startswith('SUCCESS: '):
                    error = False
                    response_complete = True
                    _, status_text = lastline.split(": ", 1)
                elif lastline == "END":
                    error = False
                    response_complete = True
                    status_text = None
                else:
                    # Other lines do not complete a response
                    pass

            # logger.debug(f'Result received command: {response}')
            result = OmiCommandResult(command.command, response[:-1], error, status_text)

            if not command.result.cancelled():
                command.result.set_result(result)

            logger.debug(f"Command done.")

    @override
    def pause_writing(self) -> None:
        self._can_send.clear()

    @override
    def resume_writing(self) -> None:
        self._can_send.set()

    @override
    def connection_made(self, transport) -> None:
        peername = transport.get_extra_info('peername')
        logger.info('Connection from {}'.format(peername))
        self.transport = transport
        self._can_send.set()

    def _check_pw_response(self, fut: Future[OmiCommandResult]) -> None:
        if fut.exception():
            logger.error(f"Error authenticating with password: {fut.exception()}")
            self.transport.close()
            return

        result = fut.result()

        if result.error or result.status_text != "password is correct":
            logger.error(f"Received unexpected status after trying to authenticate: {result.status_text!r}")
            self.transport.close()
            return

    def handle_password_prompt(self) -> None:
        # OMI expects us to authenticate with the password just on
        # its own on a line
        if self._connect_data.password:
            fut = self.queue_command(f"{self._connect_data.password}")
            fut.add_done_callback(self._check_pw_response)
        else:
            logger.error("No password provided for authentication")
            self.transport.close()

    @override
    def data_received(self, data: bytes) -> None:
        # OMI protocol is pure text so decode everything as UTF-8
        message = data
        self.recv_buffer += message

        # Management protocol does not add a newline after the password prompt
        if not self._management_ready.is_set() and self.recv_buffer.startswith(OMI_PASSWORD_PROMPT):
            logger.debug(f"Received password prompt")
            self.recv_buffer = self.recv_buffer[len(OMI_PASSWORD_PROMPT) + 1:]
            self.handle_password_prompt()
            return

        parts = self.recv_buffer.split(b"\r\n")

        # pass complete lines to recvLine
        for part in parts[:-1]:
            part = part.decode()
            logger.debug(f'Line received: {part!r}')
            self.recv_line(part)

        # keep the last incomplete line for the next call
        self.recv_buffer = parts[-1]

    def recv_line(self, line: str) -> None:
        if line.startswith(">"):
            # this is an asynchronous message
            self.recv_notify(line)
        else:
            # normal message get passed to the _send_loop task
            self._response.append(line)
            self._response_ready.set()

    def recv_notify(self, line: str) -> None:
        if not ":" in line:
            logger.warning("Invalid line received: " + line)
            return

        command, args = line[1:].split(":", 1)

        # do dynamic dispatch based on command to call a handler
        if not self.dispatch_to_handler(f"recv_notify_{command}", args):
            logger.info("Unknown notify line received: " + line)





    def dispatch_to_handler(self, handlername:str, *args, **kwargs):
        """
        Looks up if this class or a subclass has a handler for the given
        command and either directly calls it or schedules it as a coroutine.
        :return: true if a handler was found and called
        """
        if hasattr(self, handlername):
            handler = getattr(self, handlername)
            if inspect.iscoroutinefunction(handler):
                logger.debug(f"Calling async handler {handler}")
                task = self.add_background_task(handler(*args, **kwargs), handlername)
            else:
                try:
                    logger.debug(f"Calling handler {handler}")
                    handler(*args, **kwargs)
                except Exception as e:
                    logger.error(f"Error executing handler {handlername}: {e}", exc_info=True)

            return True
        else:
            return False

    def _background_task_done(self, handler_name:str, task: Task):
        self.running_tasks.remove(task)
        if task.exception():
            logger.error(f"Error executing background task {handler_name}: {task.exception()}")

    def add_background_task(self, func:Coroutine, name:Optional[str]=None) -> Task:
        """
        Schedules an async task to run in the background and keep a
        reference to the task so it will not be garbage collected.
        """
        task = asyncio.create_task(func)
        self.running_tasks.add(task)

        if not name:
            name = repr(func)

        task.add_done_callback(partial(self._background_task_done, name))
        return task


    def recv_notify_INFO(self, args: str) -> None:
        m = re.match(r"OpenVPN Management Interface Version (?P<version>\d+)", args)
        if m:
            self.version = int(m.group("version"))
            self.queue_command("version 6")
            self._management_ready.set()
        else:
            logger.warning(f"Unknown INFO line received: {args}")

    def recv_notify_BYTECOUNT(self, args: str) -> None:
        bytes_received, bytes_sent = args.split(",", 1)
        self.bytes_sent = int(bytes_sent)
        self.bytes_received = int(bytes_received)

    async def _release_hold_task(self, hold_time: int = 0) -> None:
        await asyncio.sleep(hold_time)
        await self.queue_command("hold release")

    def recv_notify_HOLD(self, args):
        _text, hold_time = args.split(":", 1)
        hold_time = int(hold_time)

        self.add_background_task(self._release_hold_task(hold_time))

    def queue_command(self, command: str) -> Future[OmiCommandResult]:
        cmd = OmiSendCommand(command, Future())
        self._send_queue.put_nowait(cmd)
        return cmd.result

    async def management_ready(self) -> int:
        """
        Waits until the management interface is ready. Returns the management interface version.
        """
        await self._management_ready.wait()
        return self.version

    def send_line(self, line: str) -> None:
        logger.debug(f"Sending line: {line}")
        self.transport.write(f"{line}\n".encode())

    """
    Set the bytecount interval. Use 0 to disable
    """

    async def set_bytecount_interval(self, interval: int):
        return await self.queue_command(f"bytecount {interval}")

    async def enable_log(self):
        return await self.queue_command("log on")

    def recv_notify_LOG(self, args):
        # >LOG:1786453401,D,MANAGEMENT: CMD 'bytecount 30'
        timestamp, level, message = args.split(",", 2)

        timestamp = datetime.fromtimestamp(int(timestamp))
        level = level.strip()
        message = message.strip()
        self.log_message(timestamp, level, message)

    def log_message(self, time:datetime, level:str, message:str):
        """
        A new log message has been received. This method is intended
        to be overridden by a subclass to handle the log messages.
        :param time:    time in local time format
        :param level:   level of the log message
        :param message: the log message itself
        :return:
        """
        logger.debug(f"Received log message: {time}, {level}, {message}")
