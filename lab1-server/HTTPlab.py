# =====================================================================
#  HTTPlab.py — HTTP server on port 8080 (mini REST API)
#
#  Start:  py HTTPlab.py      Stop: Ctrl+C
#
#  HTTP/1.x is text over a TCP connection, and it solves the framing
#  problem seen in the TCP server with two rules: the headers end at
#  the first empty line, and the length of the body is declared in
#  Content-Length.
#      POST /notes HTTP/1.1                  <- method, path, version
#      Content-Type: application/json        <- header
#      Content-Length: 16
#                                            <- empty line: end of headers
#      {"text": "note"}                      <- body, 16 bytes
#  http.server takes care of sockets, threads and request parsing; what
#  is left here is the semantics: which resource, which method, which
#  status code.
#
#  Codes used and their meaning:
#      200 OK            request succeeded, with a body
#      201 Created       resource created (POST /notes)
#      204 No Content    succeeded, without a body (DELETE)
#      400 Bad Request   the body is not the expected one
#      404 Not Found     the path or the note does not exist
#      405 Method Not Allowed   the resource exists, the method does not
#      415 Unsupported Media Type   Content-Type not accepted
# =====================================================================

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# State shared by all requests. ThreadingHTTPServer serves each
# connection in a thread, so accesses go through a lock.
notes = {}                 # id (int) -> text (str)
next_id = 1                # next id to assign
lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    # http.server creates one Handler per request and calls the matching
    # do_<METHOD> method; a method without a do_* gets 501.

    # --- Responses ----------------------------------------------------

    def send_json(self, status, obj):
        # Every response with a body is JSON and declares it, as the
        # assignment asks. Content-Length lets the client know where the
        # body ends.
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_empty(self, status):
        # 204: the response has no body.
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def read_body(self):
        # Exactly Content-Length bytes are read: reading more would
        # block waiting for data that will never arrive.
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length)

    def get_note_id(self, path):
        # "/notes/12" -> 12; a non-numeric id -> None, which then
        # matches no note and produces 404.
        part = path[len("/notes/"):]
        if part.isdigit():
            return int(part)
        return None

    # --- GET ----------------------------------------------------------

    def do_GET(self):
        # The request target is path + query string: routing is done on
        # the path alone.
        url = urlparse(self.path)
        path = url.path

        if path == "/":
            self.send_json(200, {"status": "ok"})

        # /echo?msg=<text>: parse_qs applies percent-decoding
        # (%20, +, ...), so the value returned is the decoded one.
        elif path == "/echo":
            params = parse_qs(url.query, keep_blank_values=True)
            if "msg" in params:
                self.send_json(200, {"msg": params["msg"][0]})
            else:
                self.send_json(400, {"error": "missing msg"})

        # The /notes collection exists but does not support GET: 405,
        # not 404.
        elif path == "/notes":
            self.send_json(405, {"error": "method not allowed"})

        elif path.startswith("/notes/"):
            id = self.get_note_id(path)
            with lock:
                text = notes.get(id)
            if text is None:
                self.send_json(404, {"error": "note not found"})
            else:
                self.send_json(200, {"id": id, "text": text})

        else:
            self.send_json(404, {"error": "not found"})

    # --- POST ---------------------------------------------------------

    def do_POST(self):
        global next_id
        path = urlparse(self.path).path

        # The body must be read even when the response will be an error:
        # otherwise it would be left in the connection's stream.
        body = self.read_body()

        if path.startswith("/notes/"):
            self.send_json(405, {"error": "method not allowed"})
            return
        if path != "/notes":
            self.send_json(404, {"error": "not found"})
            return

        # The checks go from the container to the content: first the
        # declared type (415), then the syntax (400), then the fields
        # (400). The Content-Type can carry parameters
        # ("; charset=utf-8"): only the type is compared.
        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";")[0].strip().lower() != "application/json":
            self.send_json(415, {"error": "application/json required"})
            return

        try:
            data = json.loads(body)
        except ValueError:
            self.send_json(400, {"error": "invalid JSON"})
            return

        # Valid JSON is not enough: it must be an object with a string "text".
        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            self.send_json(400, {"error": "a text field of type string is required"})
            return

        # Reading and incrementing the id in the same critical section:
        # two simultaneous POSTs cannot get the same id.
        with lock:
            id = next_id
            next_id = next_id + 1
            notes[id] = data["text"]
        self.send_json(201, {"id": id})

    # --- DELETE -------------------------------------------------------

    def do_DELETE(self):
        path = urlparse(self.path).path

        if path == "/notes":
            self.send_json(405, {"error": "method not allowed"})
        elif path.startswith("/notes/"):
            id = self.get_note_id(path)
            # Check and deletion under the same lock: of two concurrent
            # DELETEs only one answers 204.
            with lock:
                existed = id in notes
                if existed:
                    del notes[id]
            if existed:
                self.send_empty(204)
            else:
                self.send_json(404, {"error": "note not found"})
        else:
            self.send_json(404, {"error": "not found"})

    # --- Unsupported methods (PUT, PATCH) -----------------------------
    # Without these handlers the library would answer 501; the
    # assignment asks for 405 on /notes, and 404 on the other paths.

    def method_not_allowed(self):
        self.read_body()
        path = urlparse(self.path).path
        if path == "/notes" or path.startswith("/notes/"):
            self.send_json(405, {"error": "method not allowed"})
        else:
            self.send_json(404, {"error": "not found"})

    do_PUT = method_not_allowed
    do_PATCH = method_not_allowed


server = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
print("HTTP server listening on port 8080")
server.serve_forever()
