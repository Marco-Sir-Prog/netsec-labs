# =====================================================================
#  OnionLab.py — the server behind the onion service (port 8090)
#
#  Start:  py OnionLab.py      Stop: Ctrl+C
#
#  A single HTTP process, reachable by two routes:
#    - from the VPN:  http://<VPN IP>:8090/...
#    - from Tor:      http://<address>.onion/...
#  In the second case it is the local Tor process that receives the
#  connection from the circuit and forwards it to 127.0.0.1:8090
#  (HiddenServicePort in the torrc): the server never talks directly to
#  the Tor network and does not see the client's address.
#
#  The proof of possession in the assignment relies on this: the
#  checker sends a token to /claim going through Tor and reads it back
#  from the VPN. If the two values match, whoever controls the VPN
#  address also controls the onion service. Since it is a single
#  process, the state is shared without any extra mechanism.
#
#  The v3 client authorization is NOT in this file: Tor enforces it.
#  With a public key in authorized_clients/ the service descriptor is
#  encrypted, and a client that does not hold the matching private key
#  cannot even work out how to reach it.
# =====================================================================

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Last token received with POST /claim. It is a single variable
# replaced with one assignment, so no lock is needed.
last_token = ""


class Handler(BaseHTTPRequestHandler):

    def send_text(self, status, text):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # GET / -> 200: the "page" of the onion site.
        if self.path == "/":
            self.send_text(200, "ok")

        # GET /claim -> the last token received, as plain text.
        elif self.path == "/claim":
            self.send_text(200, last_token)

        else:
            self.send_text(404, "not found")

    def do_POST(self):
        global last_token

        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)

        # POST /claim: the body is the token, in plain text.
        if self.path == "/claim":
            last_token = body.decode()
            self.send_text(200, "ok")
        else:
            self.send_text(404, "not found")


# Listening on all interfaces: Tor comes in from 127.0.0.1, the checker
# from the VPN interface. GET /claim must stay reachable on the VPN,
# because that is where the checker reads the token back.
server = ThreadingHTTPServer(("0.0.0.0", 8090), Handler)
print("Server listening on port 8090")
server.serve_forever()
