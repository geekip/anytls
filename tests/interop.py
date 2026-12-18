#!/usr/bin/env python3
"""Exercise both SOCKS5 clients against a running AnyTLS server in an isolated test network."""

import argparse
import json
import os
import re
import select
import socket
import struct
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

LOCAL = "127.0.0.1"
TIMEOUT = 10


def check(ok, detail):
  if not ok:
    raise AssertionError(detail)


def receive(sock, size):
  data = bytearray()
  while len(data) < size:
    chunk = sock.recv(size - len(data))
    if not chunk:
      raise EOFError(f"received {len(data)} of {size} bytes")
    data.extend(chunk)
  return data


def address(endpoint):
  host, port = endpoint
  return b"\x01" + socket.inet_aton(host) + struct.pack("!H", port)


def negotiate(sock, command, endpoint):
  sock.sendall(b"\x05\x01\x00")
  check(receive(sock, 2) == b"\x05\x00", "SOCKS5 greeting rejected")
  sock.sendall(bytes([5, command, 0]) + address(endpoint))
  header = receive(sock, 4)
  check(header == b"\x05\x00\x00\x01", f"unexpected SOCKS5 reply {header.hex()}")
  return socket.inet_ntoa(receive(sock, 4)), int.from_bytes(receive(sock, 2), "big")


@contextmanager
def proxy(args, name, password):
  with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
    tcp.bind((LOCAL, 0))
    endpoint = tcp.getsockname()
    udp.bind(endpoint)
  host, port = args.server.rsplit(":", 1)
  with tempfile.TemporaryDirectory() as tmp:
    if name == "mihomo":
      config = {
        "socks-port": endpoint[1], "allow-lan": False, "log-level": "warning",
        "proxies": [{"name": "test", "type": "anytls", "server": host,
                     "port": int(port), "password": password, "udp": True,
                     "skip-cert-verify": True}],
        "rules": ["MATCH,test"],
      }
      Path(tmp, "config.yaml").write_text(json.dumps(config))
      cmd = [args.mihomo, "-d", tmp]
    else:
      cmd = [args.client, "-l", f"{LOCAL}:{endpoint[1]}", "-s", args.server, "-p", password]
    with subprocess.Popen(cmd) as proc:
      try:
        deadline = time.monotonic() + TIMEOUT
        while proc.poll() is None:
          with socket.socket() as probe:
            ready = probe.connect_ex(endpoint) == 0
          if ready:
            yield endpoint
            return
          if time.monotonic() >= deadline:
            raise TimeoutError(f"{name} did not start")
          time.sleep(0.05)
        raise RuntimeError(f"{name} exited with code {proc.returncode}")
      finally:
        proc.terminate()


def event(log, pattern):
  # The server log can be streamed back over SSH after the reply arrives.
  deadline = time.monotonic() + TIMEOUT
  data = ""
  while time.monotonic() < deadline:
    data += log.read()
    match = re.search(pattern, data)
    if match:
      return match.groups()
    time.sleep(0.05)
  raise TimeoutError(f"missing server event {pattern}")


def tcp_echo(endpoint, target, log, size):
  log.seek(0, os.SEEK_END)
  payload = os.urandom(size)
  with socket.create_connection(endpoint, TIMEOUT) as sock:
    negotiate(sock, 1, target.getsockname())
    sock.sendall(payload)
    peer, source = target.accept()
    with peer:
      peer.settimeout(TIMEOUT)
      data = receive(peer, size)
      check(data == payload, "TCP request mismatch")
      peer.sendall(data)
    check(receive(sock, size) == payload, "TCP response mismatch")
    check(sock.recv(1) == b"", "TCP stream did not end cleanly")
  session, stream = event(log, r"session=(\d+) stream=(\d+) tcp\b")
  print(f"TCP {size} bytes via {source[0]} session={session} stream={stream}", flush=True)
  return session, stream


def udp_echo(endpoint, target, log):
  log.seek(0, os.SEEK_END)
  with socket.create_connection(endpoint, TIMEOUT) as control, socket.socket(type=socket.SOCK_DGRAM) as udp:
    udp.settimeout(TIMEOUT)
    udp.bind((LOCAL, 0))
    relay = negotiate(control, 3, udp.getsockname())
    udp.connect(relay)
    header = b"\0\0\0" + address(target.getsockname())
    for size in (31, 1200):
      payload = os.urandom(size)
      udp.send(header + payload)
      data, source = target.recvfrom(65535)
      check(data == payload, "UDP request mismatch")
      target.sendto(data, source)
      check(udp.recv(65535) == header + payload, "UDP response mismatch")
  session, stream = event(log, r"session=(\d+) stream=(\d+) udp\b")
  print(f"UDP PASS 31+1200 bytes via {source[0]} session={session} stream={stream}", flush=True)


def bad_password(endpoint, target, log):
  log.seek(0, os.SEEK_END)
  with socket.create_connection(endpoint, TIMEOUT) as sock:
    negotiate(sock, 1, target.getsockname())
    try:
      sock.sendall(b"wrong password")
      check(not sock.recv(1), "unexpected reply with wrong password")
    except (ConnectionResetError, BrokenPipeError) as err:
      print(f"Rejected SOCKS connection closed with {err.strerror}", flush=True)
  session, = event(log, r"session=(\d+) auth failed\b")
  check(not select.select([target], [], [], 0)[0], "target reached with wrong password")
  print(f"AUTH PASS session={session} rejected, no target connection", flush=True)


def main():
  parser = argparse.ArgumentParser(description=__doc__)
  parser.add_argument("--server", required=True, help="server IPv4:port")
  parser.add_argument("--bind", default=LOCAL, help="echo IPv4 reachable from the server")
  parser.add_argument("--client", default="anytls-client")
  parser.add_argument("--mihomo", default="mihomo")
  parser.add_argument("--log", type=Path, required=True, help="live verbose server log")
  args = parser.parse_args()
  password = os.environ.pop("ANYTLS_PASSWORD")
  with args.log.open() as log, socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
    for target in (tcp, udp):
      target.bind((args.bind, 0))
      target.settimeout(TIMEOUT)
    tcp.listen()
    for name in ("anytls-client", "mihomo"):
      print(f"Testing {name}", flush=True)
      with proxy(args, name, password) as endpoint:
        first = tcp_echo(endpoint, tcp, log, 65537)
        second = tcp_echo(endpoint, tcp, log, 257)
        check(first[0] == second[0] and first[1] != second[1], "missing distinct streams on one session")
        print("TCP PASS; reuse PASS", flush=True)
        udp_echo(endpoint, udp, log)
      with proxy(args, name, password + "-wrong") as endpoint:
        bad_password(endpoint, tcp, log)


if __name__ == "__main__":
  main()
