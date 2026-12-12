# =====================================================================
#  HTTP3lab.py — HTTP/3 (UDP 4433) + classic HTTPS (TCP 4433)
#
#  First, only once:
#      py -m pip install aioquic        (also installs cryptography)
#      py Genera_certificato.py         (the same one as the HTTPS server)
#  Start:  py HTTP3lab.py   Stop: Ctrl+C
#
#  HTTP/1.1 and HTTP/2 travel over TCP + TLS. HTTP/3 travels over QUIC,
#  a transport built on top of UDP that integrates what used to be
#  split between TCP and TLS: connection setup, encryption (TLS 1.3),
#  retransmissions and congestion control.
#
#  The difference the exercise puts to the test is STREAMS. A QUIC
#  connection contains many independent streams, and each HTTP/3
#  request takes up one. On TCP a lost packet blocks everything that
#  follows it (head-of-line blocking); in QUIC it blocks only its own
#  stream. This is why the checker can send several POST /hash requests
#  in parallel on the same connection.
#
#  TCP and UDP have separate port spaces: 4433/tcp and 4433/udp can be
#  listening at the same time. A client arriving over TCP learns that
#  HTTP/3 exists from the Alt-Svc header.
#
#  The standard library does not implement QUIC: aioquic does.
# =====================================================================

import asyncio
import hashlib
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived


# =====================================================================
# Resource logic: a single function, called by both the TCP front end
# and the QUIC one. The service is the same; only the transport
# changes, and it is passed as a parameter for /proto.
# Returns (status code, text).
# =====================================================================
def respond(method, path, body, protocol):
    if method == "GET" and path == "/":
        return 200, "ok"

    # /proto: the protocol THIS request arrived with.
    if method == "GET" and path == "/proto":
        return 200, protocol

    # /hash: SHA-256 of the body, in hexadecimal.
    if method == "POST" and path == "/hash":
        return 200, hashlib.sha256(body).hexdigest()

    return 404, "not found"


# =====================================================================
# PART 1 — HTTPS over TCP 4433
# =====================================================================
class TCPHandler(BaseHTTPRequestHandler):

    protocol_version = "HTTP/1.1"

    def process(self, method):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)

        # request_version is the version declared by the client in the
        # request line: it is the correct answer for /proto over TCP.
        status, text = respond(method, self.path, body, self.request_version)

        data = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        # Alt-Svc announces that the same service is available over
        # HTTP/3 on port 4433 (UDP) of the same host.
        self.send_header("Alt-Svc", 'h3=":4433"')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.process("GET")

    def do_POST(self):
        self.process("POST")


# =====================================================================
# PART 2 — HTTP/3 over QUIC (UDP 4433)
#
# aioquic creates an H3Protocol for each QUIC connection and calls
# quic_event_received on every transport event. It is an event-driven
# model: there is no blocking recv(), the library does the notifying.
# =====================================================================
class H3Protocol(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # HTTP/3 layer on top of the QUIC connection: it interprets the
        # HEADERS and DATA frames and handles header compression (QPACK).
        self.h3 = H3Connection(self._quic)

        # Requests in progress: stream_id -> [method, path, body].
        # With several requests in parallel the frames of the different
        # streams arrive interleaved: the stream_id says which request
        # each piece belongs to. It is the TCP server's buffer, one per
        # stream.
        self.requests = {}

    def quic_event_received(self, quic_event):
        for event in self.h3.handle_event(quic_event):

            # Headers of a new request. In HTTP/3 (as in HTTP/2) there
            # is no request line: method and path are the :method and
            # :path pseudo-headers.
            if isinstance(event, HeadersReceived):
                headers = dict(event.headers)
                method = headers[b":method"].decode()
                path = headers[b":path"].decode()
                self.requests[event.stream_id] = [method, path, b""]
                # Request without a body (GET): the stream closes at once.
                if event.stream_ended:
                    self.complete(event.stream_id)

            # A fragment of the body. A 256 KB body arrives in many DATA
            # frames: it is accumulated and the reply is sent only once
            # the stream is closed, when the body is complete.
            elif isinstance(event, DataReceived):
                if event.stream_id in self.requests:
                    self.requests[event.stream_id][2] += event.data
                    if event.stream_ended:
                        self.complete(event.stream_id)

    def complete(self, stream_id):
        method, path, body = self.requests.pop(stream_id)
        status, text = respond(method, path, body, "HTTP/3")

        data = text.encode()
        # The response travels on the same stream as the request; the
        # status code is a pseudo-header too (:status).
        self.h3.send_headers(stream_id, [
            (b":status", str(status).encode()),
            (b"content-type", b"text/plain"),
            (b"content-length", str(len(data)).encode()),
        ])
        self.h3.send_data(stream_id, data, end_stream=True)
        self.transmit()      # send the queued UDP datagrams


# =====================================================================
# STARTUP
# =====================================================================

# --- TCP: HTTPS as in the previous server, in a thread ---
tcp_server = ThreadingHTTPServer(("0.0.0.0", 4433), TCPHandler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("server.crt", "server.key")
# ALPN negotiates the application protocol inside the TLS handshake: on
# TCP the server offers only http/1.1 (http.server does not implement
# HTTP/2).
context.set_alpn_protocols(["http/1.1"])
tcp_server.socket = context.wrap_socket(tcp_server.socket, server_side=True)
threading.Thread(target=tcp_server.serve_forever, daemon=True).start()

# --- QUIC: aioquic runs on asyncio (one thread, event-driven I/O) ---
async def main():
    # On QUIC the ALPN offered is "h3". The certificate is the same as
    # on the TCP side: in QUIC encryption is not optional, TLS 1.3 is
    # part of the transport.
    config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    config.load_cert_chain("server.crt", "server.key")
    await serve("0.0.0.0", 4433, configuration=config, create_protocol=H3Protocol)
    print("HTTPS on TCP 4433, HTTP/3 on UDP 4433")
    await asyncio.Future()       # keeps running until interrupted

asyncio.run(main())
