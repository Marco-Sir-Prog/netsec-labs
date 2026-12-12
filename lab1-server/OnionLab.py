# =====================================================================
#  OnionLab.py — il server dietro l'onion service (porta 8090)
#
#  Avvio:  py OnionLab.py      Stop: Ctrl+C
#
#  Un solo processo HTTP, raggiungibile per due strade:
#    - dalla VPN:  http://<IP VPN>:8090/...
#    - da Tor:     http://<indirizzo>.onion/...
#  Nel secondo caso è il processo Tor locale a ricevere la connessione
#  dal circuito e a inoltrarla a 127.0.0.1:8090 (HiddenServicePort nel
#  torrc): il server non parla mai direttamente con la rete Tor e non
#  vede l'indirizzo del client.
#
#  La prova di possesso della consegna si basa su questo: il checker
#  invia un token a /claim passando da Tor e lo rilegge dalla VPN. Se i
#  due valori coincidono, chi controlla l'indirizzo VPN controlla anche
#  l'onion service. Essendo un unico processo, lo stato è condiviso
#  senza alcun meccanismo aggiuntivo.
#
#  L'autorizzazione client v3 NON è in questo file: la applica Tor.
#  Con una chiave pubblica in authorized_clients/ il descrittore del
#  servizio viene cifrato, e un client che non possiede la chiave
#  privata corrispondente non riesce nemmeno a ricavare come
#  raggiungerlo.
# =====================================================================

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Ultimo token ricevuto con POST /claim. È una singola variabile
# sostituita con un'unica assegnazione, quindi non serve un lock.
ultimo_token = ""


class Handler(BaseHTTPRequestHandler):

    def send_text(self, status, testo):
        corpo = testo.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def do_GET(self):
        # GET / -> 200: la "pagina" dell'onion site.
        if self.path == "/":
            self.send_text(200, "ok")

        # GET /claim -> l'ultimo token ricevuto, come testo semplice.
        elif self.path == "/claim":
            self.send_text(200, ultimo_token)

        else:
            self.send_text(404, "non trovato")

    def do_POST(self):
        global ultimo_token

        lunghezza = int(self.headers.get("Content-Length", 0))
        corpo = self.rfile.read(lunghezza)

        # POST /claim: il corpo è il token, in testo semplice.
        if self.path == "/claim":
            ultimo_token = corpo.decode()
            self.send_text(200, "ok")
        else:
            self.send_text(404, "non trovato")


# In ascolto su tutte le interfacce: Tor arriva da 127.0.0.1, il checker
# dall'interfaccia VPN. Sulla VPN deve restare raggiungibile GET /claim,
# perché è lì che il checker rilegge il token.
server = ThreadingHTTPServer(("0.0.0.0", 8090), Handler)
print("Server in ascolto sulla porta 8090")
server.serve_forever()
