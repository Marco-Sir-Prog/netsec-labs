# =====================================================================
#  HTTP3lab.py — HTTP/3 (UDP 4433) + HTTPS classico (TCP 4433)
#
#  Prima, una volta sola:
#      py -m pip install aioquic        (installa anche cryptography)
#      py Genera_certificato.py         (lo stesso del server HTTPS)
#  Avvio:  py HTTP3lab.py   Stop: Ctrl+C
#
#  HTTP/1.1 e HTTP/2 viaggiano su TCP + TLS. HTTP/3 viaggia su QUIC, un
#  trasporto costruito sopra UDP che integra ciò che prima era diviso
#  tra TCP e TLS: apertura della connessione, cifratura (TLS 1.3),
#  ritrasmissioni e controllo di congestione.
#
#  La differenza che l'esercizio mette alla prova sono gli STREAM. Una
#  connessione QUIC contiene molti stream indipendenti, e ogni richiesta
#  HTTP/3 ne occupa uno. Su TCP un pacchetto perso blocca tutto ciò che
#  lo segue (head-of-line blocking); in QUIC blocca solo il suo stream.
#  Per questo il checker può inviare più POST /hash in parallelo sulla
#  stessa connessione.
#
#  TCP e UDP hanno spazi di porte distinti: 4433/tcp e 4433/udp possono
#  essere in ascolto insieme. Un client che arriva su TCP scopre che
#  esiste HTTP/3 dall'header Alt-Svc.
#
#  La libreria standard non implementa QUIC: lo fa aioquic.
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
# Logica delle risorse: una sola funzione, chiamata sia dal front end
# TCP sia da quello QUIC. Il servizio è lo stesso; cambia solo il
# trasporto, che viene passato come parametro per /proto.
# Restituisce (codice di stato, testo).
# =====================================================================
def rispondi(metodo, percorso, corpo, protocollo):
    if metodo == "GET" and percorso == "/":
        return 200, "ok"

    # /proto: il protocollo con cui è arrivata QUESTA richiesta.
    if metodo == "GET" and percorso == "/proto":
        return 200, protocollo

    # /hash: SHA-256 del corpo, in esadecimale.
    if metodo == "POST" and percorso == "/hash":
        return 200, hashlib.sha256(corpo).hexdigest()

    return 404, "non trovato"


# =====================================================================
# PARTE 1 — HTTPS su TCP 4433
# =====================================================================
class HandlerTCP(BaseHTTPRequestHandler):

    protocol_version = "HTTP/1.1"

    def gestisci(self, metodo):
        lunghezza = int(self.headers.get("Content-Length", 0))
        corpo = self.rfile.read(lunghezza)

        # request_version è la versione dichiarata dal client nella
        # request line: è la risposta corretta per /proto su TCP.
        status, testo = rispondi(metodo, self.path, corpo, self.request_version)

        dati = testo.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(dati)))
        # Alt-Svc annuncia che lo stesso servizio è disponibile in
        # HTTP/3 sulla porta 4433 (UDP) dello stesso host.
        self.send_header("Alt-Svc", 'h3=":4433"')
        self.end_headers()
        self.wfile.write(dati)

    def do_GET(self):
        self.gestisci("GET")

    def do_POST(self):
        self.gestisci("POST")


# =====================================================================
# PARTE 2 — HTTP/3 su QUIC (UDP 4433)
#
# aioquic crea un ProtocolloH3 per ogni connessione QUIC e chiama
# quic_event_received a ogni evento del trasporto. È un modello a
# eventi: non c'è una recv() bloccante, è la libreria a notificare.
# =====================================================================
class ProtocolloH3(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Strato HTTP/3 sopra la connessione QUIC: interpreta i frame
        # HEADERS e DATA e gestisce la compressione degli header (QPACK).
        self.h3 = H3Connection(self._quic)

        # Richieste in corso: stream_id -> [metodo, percorso, corpo].
        # Con più richieste in parallelo i frame dei diversi stream
        # arrivano interlacciati: lo stream_id dice a quale richiesta
        # appartiene ogni pezzo. È il buffer del server TCP, uno per stream.
        self.richieste = {}

    def quic_event_received(self, evento_quic):
        for evento in self.h3.handle_event(evento_quic):

            # Header di una nuova richiesta. In HTTP/3 (come in HTTP/2)
            # non c'è una request line: metodo e percorso sono gli
            # pseudo-header :method e :path.
            if isinstance(evento, HeadersReceived):
                headers = dict(evento.headers)
                metodo = headers[b":method"].decode()
                percorso = headers[b":path"].decode()
                self.richieste[evento.stream_id] = [metodo, percorso, b""]
                # Richiesta senza corpo (GET): lo stream si chiude subito.
                if evento.stream_ended:
                    self.completa(evento.stream_id)

            # Un frammento di corpo. Un corpo da 256 KB arriva in molti
            # frame DATA: si accumula e si risponde solo a stream chiuso,
            # quando il corpo è completo.
            elif isinstance(evento, DataReceived):
                if evento.stream_id in self.richieste:
                    self.richieste[evento.stream_id][2] += evento.data
                    if evento.stream_ended:
                        self.completa(evento.stream_id)

    def completa(self, stream_id):
        metodo, percorso, corpo = self.richieste.pop(stream_id)
        status, testo = rispondi(metodo, percorso, corpo, "HTTP/3")

        dati = testo.encode()
        # La risposta viaggia sullo stesso stream della richiesta; anche
        # il codice di stato è uno pseudo-header (:status).
        self.h3.send_headers(stream_id, [
            (b":status", str(status).encode()),
            (b"content-type", b"text/plain"),
            (b"content-length", str(len(dati)).encode()),
        ])
        self.h3.send_data(stream_id, dati, end_stream=True)
        self.transmit()      # invia i datagrammi UDP in coda


# =====================================================================
# AVVIO
# =====================================================================

# --- TCP: HTTPS come nel server precedente, in un thread ---
server_tcp = ThreadingHTTPServer(("0.0.0.0", 4433), HandlerTCP)
contesto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
contesto.load_cert_chain("server.crt", "server.key")
# ALPN negozia il protocollo applicativo dentro l'handshake TLS: su TCP
# il server offre solo http/1.1 (http.server non implementa HTTP/2).
contesto.set_alpn_protocols(["http/1.1"])
server_tcp.socket = contesto.wrap_socket(server_tcp.socket, server_side=True)
threading.Thread(target=server_tcp.serve_forever, daemon=True).start()

# --- QUIC: aioquic lavora su asyncio (un thread, I/O a eventi) ---
async def main():
    # Su QUIC l'ALPN offerto è "h3". Il certificato è lo stesso del lato
    # TCP: in QUIC la cifratura non è opzionale, TLS 1.3 fa parte del
    # trasporto.
    configurazione = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    configurazione.load_cert_chain("server.crt", "server.key")
    await serve("0.0.0.0", 4433, configuration=configurazione, create_protocol=ProtocolloH3)
    print("HTTPS su TCP 4433, HTTP/3 su UDP 4433")
    await asyncio.Future()       # resta in esecuzione finché non viene interrotto

asyncio.run(main())
