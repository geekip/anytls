#!/usr/bin/env python3
"""Run wire-format checks against a temporary loopback AnyTLS server."""

import hashlib
import os
import secrets
import select
import socket
import ssl
import struct
import subprocess
import sys

from interop import LOCAL, TIMEOUT, address, check, receive

WASTE, SYN, PSH, FIN, SETTINGS, ALERT, PADDING, SYNACK, PING, PONG, SERVER_SETTINGS = range(11)
HEADER = struct.Struct("!BIH")
UOT = b"sp.v2.udp-over-tcp.arpa"
PADDING_MD5 = "75cff2ad89aadf5e257059ee571ebe11"


def frame(command, stream=0, data=b""):
  return HEADER.pack(command, stream, len(data)) + data


def expect(sock, command, stream=0):
  cmd, sid, length = HEADER.unpack(receive(sock, HEADER.size))
  check((cmd, sid) == (command, stream), f"expected {command}/{stream}, got {cmd}/{sid}")
  return receive(sock, length)


def expect_data(sock, stream, data):
  result = bytearray()
  while len(result) < len(data):
    result.extend(expect(sock, PSH, stream))
  check(result == data, f"unexpected payload on stream {stream}: {result!r}")


def tcp(sock, version):
  with socket.create_server((LOCAL, 0)) as target:
    target.settimeout(TIMEOUT)
    dest = address(target.getsockname())
    sock.sendall(frame(SYN, 1) + frame(PSH, 1, dest[:3]) + frame(PSH, 1, dest[3:] + b"hello"))
    if version == 2:
      check(not expect(sock, SYNACK, 1), "TCP connect failed")
    peer, _ = target.accept()
    with peer:
      peer.settimeout(TIMEOUT)
      data = receive(peer, 5)
      check(data == b"hello", "bad TCP request")
      peer.sendall(data)
    expect_data(sock, 1, data)
    check(not expect(sock, FIN, 1), "nonempty FIN")
  print(f"PASS v{version} fragmented TCP address, inline data and stream EOF")


def multiplex(sock):
  with socket.create_server((LOCAL, 0)) as target:
    target.settimeout(TIMEOUT)
    dest = address(target.getsockname())
    sock.sendall(b"".join(frame(SYN, sid) + frame(PSH, sid, dest) for sid in (5, 6)))
    for sid in (5, 6):
      check(not expect(sock, SYNACK, sid), "multiplexed TCP connect failed")
    with target.accept()[0] as first, target.accept()[0] as second:
      first.settimeout(TIMEOUT)
      second.settimeout(TIMEOUT)
      sock.sendall(frame(PSH, 6, b"second") + frame(PSH, 5, b"first"))
      check(receive(first, 5) == b"first" and receive(second, 6) == b"second", "streams crossed")
      first.sendall(b"one")
      expect_data(sock, 5, b"one")
      sock.sendall(frame(FIN, 5))
      check(first.recv(1) == b"", "first stream is still open")
      second.sendall(b"two")
      expect_data(sock, 6, b"two")
      sock.sendall(frame(FIN, 6))
      check(second.recv(1) == b"", "second stream is still open")
  print("PASS concurrent TCP streams and independent close")


def udp(sock, stream, connected):
  with socket.socket(type=socket.SOCK_DGRAM) as target:
    target.bind((LOCAL, 0))
    target.settimeout(TIMEOUT)
    dest = address(target.getsockname())
    magic = bytes([3, len(UOT)]) + UOT + b"\0\0"
    request = bytes([connected]) + (dest if connected else address(("0.0.0.0", 0)))
    # UoT's per-packet IPv4 tag is 0, unlike the SOCKS address in the request.
    prefix = b"" if connected else b"\0" + dest[1:]
    packets = (b"first", b"second")
    wire = b"".join(prefix + struct.pack("!H", len(p)) + p for p in packets)
    sock.sendall(frame(SYN, stream) + frame(PSH, stream, magic + request[:2]))
    sock.sendall(frame(PSH, stream, request[2:] + wire[:1]) + frame(PSH, stream, wire[1:]))
    check(not expect(sock, SYNACK, stream), "UoT connect failed")
    for packet in packets:
      data, source = target.recvfrom(65535)
      check(data == packet, f"unexpected UDP datagram {data!r}")
      target.sendto(data, source)
    expect_data(sock, stream, wire)
    sock.sendall(frame(FIN, stream))
  print(f"PASS UoT v2 connected={connected}, split and coalesced datagrams")


def test(endpoint, password):
  ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
  ctx.check_hostname = False
  ctx.verify_mode = ssl.CERT_NONE  # The isolated server generates a self-signed certificate.
  auth = hashlib.sha256(password.encode()).digest() + b"\0\x03pad"
  with ctx.wrap_socket(socket.create_connection(endpoint, TIMEOUT)) as sock:
    sock.sendall(auth + frame(SYN, 1))
    check(expect(sock, ALERT), "missing alert for SYN before settings")
    check(not sock.recv(1), "session remained open after alert")
  print("PASS SYN before settings rejected")

  with ctx.wrap_socket(socket.create_connection(endpoint, TIMEOUT)) as sock:
    sock.sendall(auth + frame(SETTINGS, 0, b"v=1\npadding-md5=outdated"))
    scheme = expect(sock, PADDING)
    check(hashlib.md5(scheme).hexdigest() == PADDING_MD5, "unexpected padding scheme")
    tcp(sock, 1)

  with ctx.wrap_socket(socket.create_connection(endpoint, TIMEOUT)) as sock:
    settings = frame(SETTINGS, 0, b"client=\nv=2\npadding-md5=" + PADDING_MD5.encode())
    for chunk in (auth[:9], auth[9:33], auth[33:35], auth[35:] + settings[:2],
                  settings[2:9], settings[9:] + frame(WASTE, 0, b"pad") + frame(PING, 7)):
      sock.sendall(chunk)
    check(expect(sock, SERVER_SETTINGS) == b"v=2", "server did not negotiate v2")
    check(not expect(sock, PONG, 7), "nonempty PONG")
    print("PASS fragmented auth and frames, v2 settings, padding and heartbeat")
    tcp(sock, 2)
    udp(sock, 2, True)
    udp(sock, 3, False)
    with socket.socket() as closed:
      closed.bind((LOCAL, 0))  # Reserve a port without listening on it.
      sock.sendall(frame(SYN, 4) + frame(PSH, 4, address(closed.getsockname())))
      check(expect(sock, SYNACK, 4), "failed connect returned successful SYNACK")
    print("PASS TCP failure reported by SYNACK")
    multiplex(sock)


def main():
  with socket.socket() as probe:
    probe.bind((LOCAL, 0))
    endpoint = probe.getsockname()
  password = secrets.token_hex(16)
  cmd = [sys.argv[1], "-l", f"{LOCAL}:{endpoint[1]}"]
  with subprocess.Popen(cmd, stderr=subprocess.PIPE, env=dict(os.environ, ANYTLS_PASSWORD=password)) as proc:
    try:
      check(select.select([proc.stderr], [], [], TIMEOUT)[0], "server startup timed out")
      line = proc.stderr.readline()
      check(b"listening" in line, f"server startup failed: {line!r}")
      test(endpoint, password)
    finally:
      proc.terminate()
      sys.stderr.write(proc.stderr.read().decode())


if __name__ == "__main__":
  main()
