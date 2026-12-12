# =====================================================================
#  HTTPSlab.py — one process, two HTTPS servers:
#    port 8443: TLS + login with a session cookie      (LoginHandler)
#    port 8444: TLS with a client certificate, mTLS    (MTLSHandler)
#
#  The folder must contain server.crt and server.key (from
#  Genera_certificato.py) and ca.crt (the course CA, from the assignment).
#  Start:  py HTTPSlab.py           Stop: Ctrl+C
#
#  HTTPS is the same HTTP as the previous server inside a TLS channel:
#  the handlers do not change, the socket they work on does.
#
#  The two servers show two different ways of knowing who the client is:
#    - 8443: TLS authenticates only the SERVER. The client's identity is
#      established at the application level (password) and then
#      remembered with a session cookie.
#    - 8444: TLS authenticates the client TOO (mutual TLS). The server
#      asks for a certificate during the handshake and verifies it
#      against the course CA: whoever does not have a valid one is
#      rejected before an HTTP request even exists.
# =====================================================================

import json
import secrets
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie

PASSWORD = "netsec"

# Active sessions: token -> user name. The state stays on the server;
# the client gets only the token, an opaque reference that contains
# nothing that can be interpreted or forged.
sessions = {}
lock = threading.Lock()


# =====================================================================
# PORT 8443 — login with a session cookie
# =====================================================================
class LoginHandler(BaseHTTPRequestHandler):

    def send_json(self, status, obj, cookie=None):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        # Set-Cookie appears only when a cookie is passed: error
        # responses never set one.
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length)

    def logged_in_user(self):
        # The client sends the token back in the Cookie header on every
        # request. Returns the associated user, or None if the cookie is
        # missing or the token does not match any session.
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        if "session" not in cookie:
            return None
        with lock:
            return sessions.get(cookie["session"].value)

    def do_GET(self):
        if self.path == "/":
            self.send_json(200, {"status": "ok"})

        # /me is the protected resource: without a valid session -> 401.
        elif self.path == "/me":
            user = self.logged_in_user()
            if user is None:
                self.send_json(401, {"error": "not authenticated"})
            else:
                self.send_json(200, {"user": user})

        else:
            self.send_json(404, {"error": "not found"})

    def do_POST(self):
        body = self.read_body()

        if self.path != "/login":
            self.send_json(404, {"error": "not found"})
            return

        try:
            data = json.loads(body)
        except ValueError:
            self.send_json(400, {"error": "invalid JSON"})
            return
        if not isinstance(data, dict) or not isinstance(data.get("user"), str):
            self.send_json(400, {"error": "user is required"})
            return

        # Wrong credentials: 401 and no cookie.
        if data.get("password") != PASSWORD:
            self.send_json(401, {"error": "wrong password"})
            return

        # The token is the only thing protecting the session, so it must
        # be unpredictable: 128 bits from a cryptographic generator
        # (secrets), not from random.
        token = secrets.token_hex(16)
        with lock:
            sessions[token] = data["user"]

        # Cookie attributes required by the assignment:
        #   Secure   -> the browser sends it only over HTTPS, never in clear
        #   HttpOnly -> it cannot be read by JavaScript: a script
        #               injected into the page (XSS) cannot steal it
        #   Path=/   -> it is sent for every path, so for /me as well
        cookie = "session=" + token + "; Secure; HttpOnly; Path=/"
        self.send_json(200, {"user": data["user"]}, cookie)


# =====================================================================
# PORT 8444 — mTLS
# =====================================================================
class MTLSHandler(BaseHTTPRequestHandler):

    def send_text(self, status, text):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/whoami":
            # If execution gets here the handshake succeeded, so the
            # client presented a certificate signed by the course CA and
            # proved that it holds its private key. The identity is read
            # from the already verified certificate: the Common Name is
            # looked up in the subject.
            cert = self.connection.getpeercert()
            cn = ""
            for group in cert["subject"]:
                for name, value in group:
                    if name == "commonName":
                        cn = value
            self.send_text(200, cn)

        elif self.path == "/":
            self.send_text(200, "ok")

        else:
            self.send_text(404, "not found")


# =====================================================================
# STARTING THE TWO SERVERS
# =====================================================================

# --- 8443: authentication of the server only ---
login_server = ThreadingHTTPServer(("0.0.0.0", 8443), LoginHandler)

# The TLS context presents server.crt and uses its private key. The
# certificate has server.netsec.lab among its SANs: it is the name the
# checker sends as SNI and verifies.
login_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
login_context.load_cert_chain("server.crt", "server.key")

# The listening socket is wrapped in TLS: the handshake happens on
# connection, and everything the handlers read and write is encrypted.
login_server.socket = login_context.wrap_socket(login_server.socket, server_side=True)

# --- 8444: same server certificate, plus client verification ---
mtls_server = ThreadingHTTPServer(("0.0.0.0", 8444), MTLSHandler)

mtls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
mtls_context.load_cert_chain("server.crt", "server.key")
# CERT_REQUIRED: the server sends a CertificateRequest and aborts the
# handshake if the client does not present a certificate.
mtls_context.verify_mode = ssl.CERT_REQUIRED
# Only root of trust for client certificates: the course CA.
# A certificate signed by another CA does not pass verification.
mtls_context.load_verify_locations("ca.crt")

mtls_server.socket = mtls_context.wrap_socket(mtls_server.socket, server_side=True)

# serve_forever() does not return: the first server runs in a thread,
# the second one in the main thread.
threading.Thread(target=login_server.serve_forever, daemon=True).start()

print("HTTPS listening on port 8443, mTLS on port 8444")
mtls_server.serve_forever()
