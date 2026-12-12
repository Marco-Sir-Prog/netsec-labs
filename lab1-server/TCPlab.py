# =====================================================================
#  TCPlab.py — TCP server on port 9001
#  Line-based text protocol: PING / ECHO / SET / GET.
#
#  Start:  py TCPlab.py        Stop: close the terminal
#
#  The point of the exercise is FRAMING. TCP delivers a stream of bytes
#  and does not preserve message boundaries: a recv() can return half a
#  command, a whole command or several commands together, depending on
#  how the sender and the network segmented the data. The boundary
#  between messages must therefore be defined by the application
#  protocol: here it is the \n character.
# =====================================================================

import socket
import threading

# Key-value store. It is a single module-level dictionary, so it is
# shared by all connections: a value written by one client is visible
# to the others, as the assignment asks.
store = {}

# Each connection is served by a different thread: accesses to the
# store must be serialized with a lock to avoid concurrent reads and
# writes on the same structure.
lock = threading.Lock()


# ---------------------------------------------------------------------
# Protocol logic: one input line -> one reply line.
# It is separate from the network: it takes and returns strings,
# without \n.
# ---------------------------------------------------------------------
def respond(command):
    # The command name is everything before the FIRST space; the rest
    # is the argument and can itself contain spaces.
    name, space, rest = command.partition(" ")

    if name == "PING":
        return "PONG"

    # ECHO returns the argument as it is, spaces included.
    if name == "ECHO":
        return rest

    # SET <key> <value>: the key contains no spaces, the value is the
    # rest of the line. If either is missing the request is malformed.
    if name == "SET":
        key, space, value = rest.partition(" ")
        if key == "" or value == "":
            return "ERR"
        with lock:
            store[key] = value      # a new SET overwrites
        return "OK"

    # GET <key>: the value, or NOT_FOUND if the key does not exist.
    if name == "GET":
        key = rest
        if key == "":
            return "ERR"
        with lock:
            return store.get(key, "NOT_FOUND")

    # Unknown command. Commands are uppercase: "ping" ends up here.
    return "ERR"


# ---------------------------------------------------------------------
# Handling of one connection, from accept to the client closing it.
# ---------------------------------------------------------------------
def handle_client(conn):
    # Bytes received but not yet consumed. It is this buffer that
    # rebuilds the message boundaries TCP does not preserve.
    buffer = b""

    while True:
        data = conn.recv(1024)

        # recv() returning zero bytes = the client closed the
        # connection (FIN).
        if data == b"":
            break

        buffer = buffer + data

        # As long as the buffer contains a \n there is at least one
        # complete command. The first line is split off and answered;
        # what is left after the last \n is an incomplete command and
        # waits for the next recv().
        # The same loop covers both cases in the assignment:
        #   - several commands in the same segment -> several passes of
        #     the while
        #   - one command split over several segments -> no pass until
        #     its \n arrives
        # Replies go out in the order of the commands, one per command.
        while b"\n" in buffer:
            line, buffer = buffer.split(b"\n", 1)
            command = line.decode()
            reply = respond(command)

            # sendall() repeats the send until all the bytes have been
            # accepted by the kernel: a single send() can send fewer.
            conn.sendall((reply + "\n").encode())

    conn.close()


# ---------------------------------------------------------------------
# Startup: listening socket and one thread per accepted connection.
# ---------------------------------------------------------------------
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

# 0.0.0.0 = all interfaces, including the VPN one the checker connects
# from.
server.bind(("0.0.0.0", 9001))
server.listen()
print("Server listening on port 9001")

while True:
    conn, addr = server.accept()
    print("New client:", addr)

    # One thread per client: a slow or idle connection does not block
    # the accept() of the others. daemon=True makes the threads end
    # together with the main process.
    t = threading.Thread(target=handle_client, args=(conn,), daemon=True)
    t.start()
