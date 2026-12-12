# =====================================================================
#  TCPlab.py — server TCP sulla porta 9001
#  Protocollo testuale a righe: PING / ECHO / SET / GET.
#
#  Avvio:  py TCPlab.py        Stop: chiudere il terminale
#
#  Il punto dell'esercizio è il FRAMING. TCP consegna un flusso di byte
#  e non conserva i confini dei messaggi: una recv() può restituire mezzo
#  comando, un comando intero o più comandi insieme, a seconda di come
#  il mittente e la rete hanno segmentato i dati. Il confine tra i
#  messaggi lo deve quindi definire il protocollo applicativo: qui è il
#  carattere \n.
# =====================================================================

import socket
import threading

# Store chiave-valore. È un unico dizionario a livello di modulo, quindi
# è condiviso da tutte le connessioni: un valore scritto da un client è
# visibile agli altri, come chiede la consegna.
store = {}

# Ogni connessione è servita da un thread diverso: gli accessi allo
# store vanno serializzati con un lock per evitare letture e scritture
# concorrenti sulla stessa struttura.
lock = threading.Lock()


# ---------------------------------------------------------------------
# Logica del protocollo: una riga in ingresso -> una riga di risposta.
# È separata dalla rete: riceve e restituisce stringhe, senza \n.
# ---------------------------------------------------------------------
def rispondi(comando):
    # Il nome del comando è tutto ciò che precede il PRIMO spazio; il
    # resto è l'argomento e può contenere a sua volta degli spazi.
    nome, spazio, resto = comando.partition(" ")

    if nome == "PING":
        return "PONG"

    # ECHO restituisce l'argomento così com'è, spazi compresi.
    if nome == "ECHO":
        return resto

    # SET <chiave> <valore>: la chiave non contiene spazi, il valore è
    # il resto della riga. Se manca uno dei due la richiesta è malformata.
    if nome == "SET":
        chiave, spazio, valore = resto.partition(" ")
        if chiave == "" or valore == "":
            return "ERR"
        with lock:
            store[chiave] = valore      # un nuovo SET sovrascrive
        return "OK"

    # GET <chiave>: il valore, oppure NOT_FOUND se la chiave non esiste.
    if nome == "GET":
        chiave = resto
        if chiave == "":
            return "ERR"
        with lock:
            return store.get(chiave, "NOT_FOUND")

    # Comando sconosciuto. I comandi sono maiuscoli: "ping" finisce qui.
    return "ERR"


# ---------------------------------------------------------------------
# Gestione di una connessione, dall'accept alla chiusura del client.
# ---------------------------------------------------------------------
def gestisci_client(conn):
    # Byte ricevuti ma non ancora consumati. È questo buffer a
    # ricostruire i confini dei messaggi che TCP non conserva.
    buffer = b""

    while True:
        dati = conn.recv(1024)

        # recv() che restituisce zero byte = il client ha chiuso la
        # connessione (FIN).
        if dati == b"":
            break

        buffer = buffer + dati

        # Finché il buffer contiene un \n c'è almeno un comando completo.
        # Si stacca la prima riga e si risponde; ciò che resta dopo
        # l'ultimo \n è un comando incompleto e aspetta la recv() seguente.
        # Lo stesso ciclo copre entrambi i casi della consegna:
        #   - più comandi nello stesso segmento  -> più giri del while
        #   - un comando spezzato su più segmenti -> nessun giro finché
        #     non arriva il suo \n
        # Le risposte escono nell'ordine dei comandi, una per comando.
        while b"\n" in buffer:
            riga, buffer = buffer.split(b"\n", 1)
            comando = riga.decode()
            risposta = rispondi(comando)

            # sendall() ripete la send finché tutti i byte sono stati
            # accettati dal kernel: una send() singola può inviarne meno.
            conn.sendall((risposta + "\n").encode())

    conn.close()


# ---------------------------------------------------------------------
# Avvio: socket in ascolto e un thread per ogni connessione accettata.
# ---------------------------------------------------------------------
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

# 0.0.0.0 = tutte le interfacce, compresa quella della VPN da cui si
# collega il checker.
server.bind(("0.0.0.0", 9001))
server.listen()
print("Server in ascolto sulla porta 9001")

while True:
    conn, indirizzo = server.accept()
    print("Nuovo client:", indirizzo)

    # Un thread per client: una connessione lenta o inattiva non blocca
    # l'accept() delle altre. daemon=True fa terminare i thread insieme
    # al processo principale.
    t = threading.Thread(target=gestisci_client, args=(conn,), daemon=True)
    t.start()
