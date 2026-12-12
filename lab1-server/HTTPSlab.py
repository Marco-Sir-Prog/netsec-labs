# =====================================================================
#  HTTPSlab.py — un processo, due server HTTPS:
#    porta 8443: TLS + login con cookie di sessione   (HandlerLogin)
#    porta 8444: TLS con certificato client, mTLS     (HandlerMTLS)
#
#  Servono nella cartella server.crt e server.key (da
#  Genera_certificato.py) e ca.crt (la CA del corso, dalla consegna).
#  Avvio:  py HTTPSlab.py           Stop: Ctrl+C
#
#  HTTPS è lo stesso HTTP del server precedente dentro un canale TLS:
#  gli handler non cambiano, cambia il socket su cui lavorano.
#
#  I due server mostrano due modi diversi di sapere chi è il client:
#    - 8443: TLS autentica solo il SERVER. L'identità del client è
#      stabilita a livello applicativo (password) e poi ricordata con un
#      cookie di sessione.
#    - 8444: TLS autentica ANCHE il client (mutual TLS). Il server chiede
#      un certificato durante l'handshake e lo verifica contro la CA del
#      corso: chi non ne ha uno valido viene rifiutato prima che esista
#      una richiesta HTTP.
# =====================================================================

import json
import secrets
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie

PASSWORD = "netsec"

# Sessioni attive: token -> nome utente. Lo stato resta sul server; al
# client va solo il token, un riferimento opaco che non contiene nulla
# di interpretabile o falsificabile.
sessioni = {}
lock = threading.Lock()


# =====================================================================
# PORTA 8443 — login con cookie di sessione
# =====================================================================
class HandlerLogin(BaseHTTPRequestHandler):

    def send_json(self, status, oggetto, cookie=None):
        corpo = json.dumps(oggetto).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(corpo)))
        # Set-Cookie compare solo quando viene passato un cookie: le
        # risposte di errore non ne impostano mai uno.
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(corpo)

    def read_body(self):
        lunghezza = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(lunghezza)

    def utente_loggato(self):
        # Il client rimanda il token nell'header Cookie a ogni richiesta.
        # Restituisce l'utente associato, o None se il cookie manca o il
        # token non corrisponde a nessuna sessione.
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        if "session" not in cookie:
            return None
        with lock:
            return sessioni.get(cookie["session"].value)

    def do_GET(self):
        if self.path == "/":
            self.send_json(200, {"status": "ok"})

        # /me è la risorsa protetta: senza una sessione valida -> 401.
        elif self.path == "/me":
            utente = self.utente_loggato()
            if utente is None:
                self.send_json(401, {"error": "non autenticato"})
            else:
                self.send_json(200, {"user": utente})

        else:
            self.send_json(404, {"error": "non trovato"})

    def do_POST(self):
        corpo = self.read_body()

        if self.path != "/login":
            self.send_json(404, {"error": "non trovato"})
            return

        try:
            dati = json.loads(corpo)
        except ValueError:
            self.send_json(400, {"error": "JSON non valido"})
            return
        if not isinstance(dati, dict) or not isinstance(dati.get("user"), str):
            self.send_json(400, {"error": "serve user"})
            return

        # Credenziali errate: 401 e nessun cookie.
        if dati.get("password") != PASSWORD:
            self.send_json(401, {"error": "password errata"})
            return

        # Il token è l'unica cosa che protegge la sessione, quindi deve
        # essere imprevedibile: 128 bit da un generatore crittografico
        # (secrets), non da random.
        token = secrets.token_hex(16)
        with lock:
            sessioni[token] = dati["user"]

        # Attributi del cookie richiesti dalla consegna:
        #   Secure   -> il browser lo invia solo su HTTPS, mai in chiaro
        #   HttpOnly -> non è leggibile da JavaScript: uno script
        #               iniettato nella pagina (XSS) non può rubarlo
        #   Path=/   -> viene inviato per tutti i percorsi, quindi anche /me
        cookie = "session=" + token + "; Secure; HttpOnly; Path=/"
        self.send_json(200, {"user": dati["user"]}, cookie)


# =====================================================================
# PORTA 8444 — mTLS
# =====================================================================
class HandlerMTLS(BaseHTTPRequestHandler):

    def send_text(self, status, testo):
        corpo = testo.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def do_GET(self):
        if self.path == "/whoami":
            # Se l'esecuzione arriva qui l'handshake è riuscito, quindi
            # il client ha presentato un certificato firmato dalla CA del
            # corso e ha dimostrato di possederne la chiave privata.
            # L'identità si legge dal certificato già verificato: nel
            # subject si cerca il Common Name.
            cert = self.connection.getpeercert()
            cn = ""
            for gruppo in cert["subject"]:
                for nome, valore in gruppo:
                    if nome == "commonName":
                        cn = valore
            self.send_text(200, cn)

        elif self.path == "/":
            self.send_text(200, "ok")

        else:
            self.send_text(404, "non trovato")


# =====================================================================
# AVVIO DEI DUE SERVER
# =====================================================================

# --- 8443: autenticazione del solo server ---
server_login = ThreadingHTTPServer(("0.0.0.0", 8443), HandlerLogin)

# Il contesto TLS presenta server.crt e ne usa la chiave privata. Il
# certificato contiene server.netsec.lab tra i SAN: è il nome che il
# checker invia come SNI e che verifica.
contesto_login = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
contesto_login.load_cert_chain("server.crt", "server.key")

# Il socket in ascolto viene avvolto in TLS: l'handshake avviene alla
# connessione, e tutto ciò che gli handler leggono e scrivono è cifrato.
server_login.socket = contesto_login.wrap_socket(server_login.socket, server_side=True)

# --- 8444: stesso certificato server, più la verifica del client ---
server_mtls = ThreadingHTTPServer(("0.0.0.0", 8444), HandlerMTLS)

contesto_mtls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
contesto_mtls.load_cert_chain("server.crt", "server.key")
# CERT_REQUIRED: il server invia una CertificateRequest e interrompe
# l'handshake se il client non presenta un certificato.
contesto_mtls.verify_mode = ssl.CERT_REQUIRED
# Unica radice di fiducia per i certificati client: la CA del corso.
# Un certificato firmato da un'altra CA non supera la verifica.
contesto_mtls.load_verify_locations("ca.crt")

server_mtls.socket = contesto_mtls.wrap_socket(server_mtls.socket, server_side=True)

# serve_forever() non ritorna: il primo server gira in un thread, il
# secondo nel thread principale.
threading.Thread(target=server_login.serve_forever, daemon=True).start()

print("HTTPS in ascolto sulla porta 8443, mTLS sulla porta 8444")
server_mtls.serve_forever()
