"""Remote, per-SSH lease for the configured IPv4 loopback port. Python 3.6+.

Only this process owns the fixed listener. SSH owns a disposable Unix socket
(or an allocated loopback TCP port). Never look up or signal sshd by PID.
"""
import asyncio
import errno
import os
import re
import signal
import socket
import stat
import subprocess
import sys
from pathlib import Path

RETRY = 2
WAIT_NOTICE = 35
LIMIT = 256
CHUNK = 65536


def unix_id(path):
    s = os.lstat(path)
    if not stat.S_ISSOCK(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o077:
        raise ValueError("unsafe forwarding socket")
    return (s.st_dev, s.st_ino, s.st_ctime_ns)


def tcp_id(port):
    # Never accept a wildcard listener (e.g. forced GatewayPorts=yes).
    # Require exactly one IPv4 loopback socket owned by the authenticated user.
    sockets = []
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        if table.endswith("6") and not os.path.exists(table):
            continue
        for line in Path(table).read_text().splitlines()[1:]:
            fields = line.split()
            addr, p = fields[1].split(":")
            if fields[3] == "0A" and int(p, 16) == port:
                sockets.append((addr, int(fields[7]), int(fields[9])))
    if len(sockets) != 1 or sockets[0][:2] != ("0100007F", os.geteuid()):
        raise ValueError("non-private or ambiguous forwarding socket")
    return sockets[0]


async def copy_stream(reader, writer):
    while True:
        data = await reader.read(CHUNK)
        if not data:
            if writer.can_write_eof():
                writer.write_eof()
            return
        writer.write(data)
        await writer.drain()


class Lease:
    def __init__(self, loop, ttl, port, path, limit, worker):
        self.loop = loop
        self.ttl = ttl
        self.port = port
        self.path = path
        self.wait_limit = limit
        self.worker_script = worker
        self.deadline = loop.time() + ttl
        self.down_deadline = None
        self.wait_start = None
        self.wait_notified = False
        self.next_try = 0
        self.paused = False
        self.live = False
        self.stopped = False
        self.upstream = None
        self.identity = None
        self.listener = None
        self.worker = None
        self.timer = None
        self.clients = {}
        self.incoming = b""
        self.output = b""

    def send(self, line):
        data = (line + "\n").encode("ascii")
        if os.write(1, data) != len(data):
            raise OSError("short status write")

    def check_upstream(self):
        identifier = unix_id(self.path) if self.path else tcp_id(self.upstream)
        if identifier != self.identity:
            raise ValueError("forward changed")

    def release(self):
        if self.listener is not None:
            self.loop.remove_reader(self.listener)
            self.listener.close()
            self.listener = None
        for task, sockets in list(self.clients.items()):
            task.cancel()
            # Once ownership passes to asyncio, close its transport, not the
            # raw descriptor (a reused fd could belong to a new connection).
            for item in sockets:
                if isinstance(item, socket.socket):
                    item.close()
                else:
                    item.transport.abort()
        self.clients.clear()

    def stop(self, reason=""):
        if self.stopped:
            return
        self.stopped = True
        if self.timer is not None:
            self.timer.cancel()
        self.loop.remove_reader(0)
        self.release()
        if self.worker:
            self.loop.remove_reader(self.worker.stdout)
            self.worker.stdin.close()  # EOF, never signal a remote process.
        if self.path and self.identity:
            try:
                if unix_id(self.path) == self.identity:
                    os.unlink(self.path)
            except (ValueError, OSError):
                pass
        try:
            if reason:
                self.send("FYL_LEASE_END " + reason)
            self.send("FYL_PROXY_GUARD_CLOSING")
        except OSError:
            pass
        if self.loop.is_running():
            self.loop.stop()

    async def relay(self, client, owners):
        streams, tasks = [], []
        try:
            reader, writer = await asyncio.open_connection(sock=client)
            streams.append(writer)
            owners[:] = [writer]
            if self.path:
                self.check_upstream()
                link = asyncio.open_unix_connection(self.path)
            else:
                link = asyncio.open_connection("127.0.0.1", self.upstream)
            other, tunnel = await asyncio.wait_for(link, 5)
            streams.append(tunnel)
            owners.append(tunnel)
            tasks = [asyncio.ensure_future(copy_stream(reader, tunnel)),
                     asyncio.ensure_future(copy_stream(other, writer))]
            await asyncio.gather(*tasks)
        except (OSError, ValueError, asyncio.TimeoutError, asyncio.CancelledError):
            pass
        finally:
            for task in tasks:
                task.cancel()
            for writer in streams:
                writer.close()
            if not streams:
                client.close()

    def accept(self):
        try:
            client, _ = self.listener.accept()
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self.stop("listener")
            return
        if len(self.clients) >= LIMIT or self.loop.time() >= self.deadline:
            client.close()
            return
        client.setblocking(False)
        owners = [client]
        task = self.loop.create_task(self.relay(client, owners))
        self.clients[task] = owners
        task.add_done_callback(lambda t: self.clients.pop(t, None))

    def worker_output(self):
        # The worker handles the existing probe/GPU/config protocol. A blocked
        # command, full SSH window or terminated worker must not stall expiry.
        try:
            data = os.read(self.worker.stdout.fileno(), 16384)
            if not data:
                self.stop("worker")
                return
            self.output += data
            while b"\n" in self.output:
                line, self.output = self.output.split(b"\n", 1)
                if line.startswith(b"FYL_GPU_TASKS "):
                    # Optional telemetry must never tear down the lease on backpressure.
                    if len(line) <= 2500:
                        try:
                            os.write(1, line + b"\n")
                        except BlockingIOError:
                            pass
                    continue
                if line.startswith((b"FYL_PROXY_GUARD_READY", b"FYL_GPU", b"FYL_CONFIG ",
                                    b"FYL_CODEX ", b"FYL_CLEAR ", b"FYL_SUFFIX ", b"FYL_HEALTH ")):
                    self.send(line.decode("ascii"))
            if len(self.output) > 8192:
                self.stop("worker")
        except (OSError, ValueError):
            self.stop("worker")

    def dispatch(self, command):
        data = (command + "\n").encode("ascii")
        if os.write(self.worker.stdin.fileno(), data) != len(data):
            raise OSError("short request write")

    def bind(self, now):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setblocking(False)
            s.bind(("127.0.0.1", self.port))
            s.listen(128)
        except OSError as error:
            s.close()
            if error.errno != errno.EADDRINUSE:
                self.stop("denied" if error.errno == errno.EACCES else "listener")
                return
            if self.wait_start is None:
                self.wait_start = now
                self.wait_notified = False
                self.send("FYL_LEASE_WAIT")
            elif now >= self.wait_start + self.wait_limit and self.deadline - now >= self.ttl - 5:
                self.stop("busy")
                return
            if not self.wait_notified and now >= self.wait_start + WAIT_NOTICE:
                self.wait_notified = True
                self.send("FYL_LEASE_WAIT_LONG")
            self.next_try = now + RETRY
            # Confirm the port is still busy at the notice and timeout boundaries,
            # even when the two-second retry interval would skip over them.
            for seconds in (WAIT_NOTICE, self.wait_limit):
                boundary = self.wait_start + seconds
                if now < boundary < self.next_try:
                    self.next_try = boundary
            return
        self.listener = s
        self.loop.add_reader(s, self.accept)
        self.wait_start = None
        self.paused = False
        self.send("FYL_LEASE_BOUND " + str(self.port))
        if self.worker is None:
            self.worker = subprocess.Popen(
                ["/bin/bash", "-c", self.worker_script, "fyl-worker", str(self.ttl), str(self.port)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                bufsize=0, close_fds=True)
            os.set_blocking(self.worker.stdin.fileno(), False)
            self.loop.add_reader(self.worker.stdout, self.worker_output)
        else:
            self.dispatch("inspect")

    def advance(self):
        if self.stopped:
            return
        try:
            now = self.loop.time()
            if now >= self.deadline:
                self.stop("expired" if self.identity else "upstream")
                return
            due = self.deadline
            if self.down_deadline is not None:
                if now >= self.down_deadline:
                    if not self.paused:
                        self.release()
                        self.wait_start = None
                        self.paused = True
                        self.send("FYL_LEASE_PAUSED")
                else:
                    due = min(due, self.down_deadline)
            elif self.live and self.identity and self.listener is None:
                if now >= self.next_try:
                    self.bind(now)
                if self.stopped:
                    return
                if self.listener is None:
                    due = min(due, self.next_try)
            if self.timer is not None:
                self.timer.cancel()
            self.timer = self.loop.call_at(due, self.advance)
        except (OSError, ValueError):
            self.stop("listener")

    def receive(self):
        try:
            data = os.read(0, 8192)
            if not data:
                self.stop()
                return
            self.incoming += data
            while not self.stopped and b"\n" in self.incoming:
                raw, self.incoming = self.incoming.split(b"\n", 1)
                cmd = raw.decode("ascii")
                now = self.loop.time()
                if cmd == "stop" or now >= self.deadline:
                    self.stop("" if cmd == "stop" else "expired")
                    return
                if cmd.startswith("upstream:") and not self.path and self.identity is None:
                    port = int(cmd[9:])
                    if not 0 < port < 65536 or port == self.port:
                        raise ValueError("invalid TCP allocation")
                    self.upstream = port
                    self.identity = tcp_id(port)
                elif cmd in ("ping", "probe", "down"):
                    # Only a Mac heartbeat renews the lease. No traffic, child
                    # output, SSH keepalive or delayed GPU job can renew it.
                    if self.identity is None:
                        # SSH has not reported the allocated TCP port yet.
                        # A ping cannot extend this initial setup deadline.
                        continue
                    self.check_upstream()
                    self.live = True
                    self.deadline = now + self.ttl
                    if cmd == "down":
                        if self.down_deadline is None:
                            self.down_deadline = now + self.ttl
                            self.wait_start = None
                    else:
                        self.down_deadline = None
                    self.advance()
                    if self.stopped:
                        return
                    self.send("FYL_PONG")
                    if cmd == "probe" and self.listener:
                        self.dispatch(cmd)
                elif self.listener:
                    if re.fullmatch("verify:[0-9]+", cmd):
                        self.check_upstream()
                        self.send("FYL_ACK " + cmd[7:])
                    elif cmd.startswith("gpu:tasks:"):
                        # Optional numeric cache hints fit in one Linux PIPE_BUF write.
                        # Never delay a heartbeat or release the listener for a busy worker.
                        if len(cmd) <= 2443 and re.fullmatch(r"gpu:tasks:[0-9a-f]{32}(:[sd][0-9ptr,-]*)?", cmd):
                            try:
                                self.dispatch(cmd)
                            except BlockingIOError:
                                pass
                    elif cmd.startswith(("config:", "gpu:")) and len(cmd) <= 128:
                        self.dispatch(cmd)
            if len(self.incoming) > (2443 if self.incoming.startswith(b"gpu:tasks:") else 512):
                self.stop("protocol")
        except (ValueError, OSError, IndexError):
            self.stop("upstream")

    def run(self):
        os.set_blocking(1, False)
        if self.path:
            self.identity = unix_id(self.path)
        self.loop.add_reader(0, self.receive)
        for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
            self.loop.add_signal_handler(sig, self.stop)
        self.advance()
        self.loop.run_forever()


def main():
    ttl, port, mode, limit, worker = sys.argv[1:]
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    lease = Lease(loop, int(ttl), int(port), None if mode == "tcp" else mode, int(limit), worker)
    def fail_closed(_loop, _event):
        lease.stop("listener")
    loop.set_exception_handler(fail_closed)
    try:
        lease.run()
    except (ValueError, OSError):
        lease.stop("upstream")
    finally:
        lease.stop()
        # Drain cancelled copies and connection attempts before loop.close().
        if hasattr(asyncio, "all_tasks"):
            pending = asyncio.all_tasks(loop)
        else:
            pending = asyncio.Task.all_tasks(loop)
        for task in pending:
            task.cancel()
        if pending:
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        loop.run_until_complete(asyncio.sleep(0))
        if lease.worker:
            try:
                lease.worker.wait(timeout=0.3)
            except subprocess.TimeoutExpired:
                pass
            lease.worker.stdout.close()
        loop.close()


if __name__ == "__main__":
    main()
