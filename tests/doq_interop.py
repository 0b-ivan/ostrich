"""DoQ mit einem unabhängigen QUIC-Client (aioquic): Aufruf `doq_interop.py <port> <gerät> <schlüssel> <cert.pem>`."""
import asyncio
import struct
import sys

from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.connection import QuicConnection
from aioquic.quic.configuration import QuicConfiguration

port, device, key, cert = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]


def query(name):
    labels = b"".join(bytes([len(s)]) + s.encode("ascii") for s in name.split("."))
    # RFC 9250 §4.2.1: Nachrichten-ID 0
    return struct.pack("!6H", 0, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!BHH", 0, 1, 1)


async def ask(protocol, name):
    wire = query(name)
    reader, writer = await protocol.create_stream()
    writer.write(struct.pack("!H", len(wire)) + wire)
    writer.write_eof()
    size, = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), 5))
    reply = await asyncio.wait_for(reader.readexactly(size), 5)
    ident, flags = struct.unpack_from("!HH", reply)
    assert ident == 0 and flags & 0x8000, "keine Antwort auf diese Anfrage"
    return flags & 0xF


class Connection:
    """Wie aioquic.asyncio.connect, aber mit IPv4-Socket (auch auf Rechnern ohne IPv6)."""

    def __init__(self, cfg):
        self.cfg = cfg

    async def __aenter__(self):
        loop = asyncio.get_running_loop()
        _, self.protocol = await loop.create_datagram_endpoint(
            lambda: QuicConnectionProtocol(QuicConnection(configuration=self.cfg)),
            local_addr=("127.0.0.1", 0),
        )
        self.protocol.connect(("127.0.0.1", port))
        await asyncio.wait_for(self.protocol.wait_connected(), 10)
        return self.protocol

    async def __aexit__(self, *_):
        self.protocol.close()
        await self.protocol.wait_closed()


def connect(_host, _port, configuration):
    return Connection(configuration)


async def main():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["doq"], server_name=f"{device}--{key}.dns.test")
    cfg.load_verify_locations(cert)
    async with connect("127.0.0.1", port, configuration=cfg) as protocol:
        assert await ask(protocol, "blocked.test") == 3, "blocked.test sollte NXDOMAIN sein"
        assert await ask(protocol, "blocked.test") == 3
    print("DoQ ok")

    cfg.server_name = f"{device}--falsch.dns.test"
    try:
        async with connect("127.0.0.1", port, configuration=cfg) as protocol:
            await ask(protocol, "blocked.test")
    except Exception:
        print("falscher Schlüssel abgewiesen")
    else:
        sys.exit("falscher Schlüssel bekam eine Antwort")


asyncio.run(main())
