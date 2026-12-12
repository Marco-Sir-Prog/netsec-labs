# =====================================================================
#  HTTPlab.py — server HTTP sulla porta 8080 (mini API REST)
#
#  Avvio:  py HTTPlab.py      Stop: Ctrl+C
#
#  HTTP/1.x è testo su una connessione TCP, e risolve il problema del
#  framing visto nel server TCP con due regole: gli header finiscono
#  alla prima riga vuota, e la lunghezza del corpo è dichiarata in
#  Content-Length.
#      POST /notes HTTP/1.1                  <- metodo, percorso, versione
#      Content-Type: application/json        <- header
#      Content-Length: 16
#                                            <- riga vuota: fine header
#      {"text": "ciao"}                      <- corpo, 16 byte
#  http.server si occupa di socket, thread e parsing della richiesta;
#  qui resta la semantica: quale risorsa, quale metodo, quale codice di
#  stato.
#
#  Codici usati e loro significato:
#      200 OK            richiesta riuscita, con corpo
#      201 Created       risorsa creata (POST /notes)
#      204 No Content    riuscita, senza corpo (DELETE)
#      400 Bad Request   il corpo non è quello atteso
#      404 Not Found     il percorso o la nota non esistono
#      405 Method Not Allowed   la risorsa esiste, il metodo no
#      415 Unsupported Media Type   Content-Type non accettato
# =====================================================================

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# Stato condiviso tra tutte le richieste. ThreadingHTTPServer serve ogni
# connessione in un thread, quindi gli accessi passano da un lock.
notes = {}                 # id (int) -> testo (str)
next_id = 1                # prossimo id da assegnare
lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    # http.server crea un Handler per richiesta e chiama il metodo
    # do_<METODO> corrispondente; un metodo senza do_* riceve 501.

    # --- Risposte -----------------------------------------------------

    def send_json(self, status, oggetto):
        # Tutte le risposte con corpo sono JSON e lo dichiarano, come
        # chiede la consegna. Content-Length permette al client di
        # sapere dove finisce il corpo.
        corpo = json.dumps(oggetto).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def send_empty(self, status):
        # 204: la risposta non ha corpo.
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def read_body(self):
        # Si leggono esattamente Content-Length byte: leggerne di più
        # bloccherebbe in attesa di dati che non arriveranno.
        lunghezza = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(lunghezza)

    def get_note_id(self, percorso):
        # "/notes/12" -> 12; un id non numerico -> None, che poi non
        # corrisponde a nessuna nota e produce 404.
        pezzo = percorso[len("/notes/"):]
        if pezzo.isdigit():
            return int(pezzo)
        return None

    # --- GET ----------------------------------------------------------

    def do_GET(self):
        # Il target della richiesta è percorso + query string: il
        # routing si fa sul solo percorso.
        url = urlparse(self.path)
        percorso = url.path

        if percorso == "/":
            self.send_json(200, {"status": "ok"})

        # /echo?msg=<testo>: parse_qs applica il percent-decoding
        # (%20, +, ...), quindi il valore restituito è quello decodificato.
        elif percorso == "/echo":
            parametri = parse_qs(url.query, keep_blank_values=True)
            if "msg" in parametri:
                self.send_json(200, {"msg": parametri["msg"][0]})
            else:
                self.send_json(400, {"error": "manca msg"})

        # La collezione /notes esiste ma non prevede GET: 405, non 404.
        elif percorso == "/notes":
            self.send_json(405, {"error": "metodo non supportato"})

        elif percorso.startswith("/notes/"):
            id = self.get_note_id(percorso)
            with lock:
                testo = notes.get(id)
            if testo is None:
                self.send_json(404, {"error": "nota non trovata"})
            else:
                self.send_json(200, {"id": id, "text": testo})

        else:
            self.send_json(404, {"error": "non trovato"})

    # --- POST ---------------------------------------------------------

    def do_POST(self):
        global next_id
        percorso = urlparse(self.path).path

        # Il corpo va letto anche quando la risposta sarà un errore:
        # altrimenti resterebbe nel flusso della connessione.
        corpo = self.read_body()

        if percorso.startswith("/notes/"):
            self.send_json(405, {"error": "metodo non supportato"})
            return
        if percorso != "/notes":
            self.send_json(404, {"error": "non trovato"})
            return

        # I controlli vanno dal contenitore al contenuto: prima il tipo
        # dichiarato (415), poi la sintassi (400), poi i campi (400).
        # Il Content-Type può portare parametri ("; charset=utf-8"): si
        # confronta solo il tipo.
        tipo = self.headers.get("Content-Type", "")
        if tipo.split(";")[0].strip().lower() != "application/json":
            self.send_json(415, {"error": "serve application/json"})
            return

        try:
            dati = json.loads(corpo)
        except ValueError:
            self.send_json(400, {"error": "JSON non valido"})
            return

        # JSON valido non basta: deve essere un oggetto con "text" stringa.
        if not isinstance(dati, dict) or not isinstance(dati.get("text"), str):
            self.send_json(400, {"error": "serve un campo text di tipo stringa"})
            return

        # Lettura e incremento dell'id nella stessa sezione critica: due
        # POST simultanee non possono ottenere lo stesso id.
        with lock:
            id = next_id
            next_id = next_id + 1
            notes[id] = dati["text"]
        self.send_json(201, {"id": id})

    # --- DELETE -------------------------------------------------------

    def do_DELETE(self):
        percorso = urlparse(self.path).path

        if percorso == "/notes":
            self.send_json(405, {"error": "metodo non supportato"})
        elif percorso.startswith("/notes/"):
            id = self.get_note_id(percorso)
            # Verifica ed eliminazione sotto lo stesso lock: di due
            # DELETE concorrenti una sola risponde 204.
            with lock:
                esisteva = id in notes
                if esisteva:
                    del notes[id]
            if esisteva:
                self.send_empty(204)
            else:
                self.send_json(404, {"error": "nota non trovata"})
        else:
            self.send_json(404, {"error": "non trovato"})

    # --- Metodi non previsti (PUT, PATCH) -----------------------------
    # Senza questi handler la libreria risponderebbe 501; la consegna
    # chiede 405 su /notes, e 404 sugli altri percorsi.

    def metodo_non_supportato(self):
        self.read_body()
        percorso = urlparse(self.path).path
        if percorso == "/notes" or percorso.startswith("/notes/"):
            self.send_json(405, {"error": "metodo non supportato"})
        else:
            self.send_json(404, {"error": "non trovato"})

    do_PUT = metodo_non_supportato
    do_PATCH = metodo_non_supportato


server = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
print("Server HTTP in ascolto sulla porta 8080")
server.serve_forever()
