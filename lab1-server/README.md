# Lab 1 – Servers (TCP, HTTP, HTTPS/mTLS, HTTP/3, Onion)

This lab is about building, not attacking: five servers in Python, written with
the standard library wherever it suffices, to see up close how these protocols
behave "on the wire". A course checker connects to the VPN address, verifies the
behavior of each server and, if it is correct, releases the flag.

| Server | File | Port | Dependencies |
|--------|------|------|--------------|
| Line-based TCP | `TCPlab.py` | 9001/tcp | – |
| HTTP, mini API | `HTTPlab.py` | 8080/tcp | – |
| HTTPS + mTLS | `HTTPSlab.py` | 8443 and 8444/tcp | certificate from `Genera_certificato.py` (`cryptography`) |
| HTTP/3 | `HTTP3lab.py` | 4433/udp and 4433/tcp | `aioquic` |
| Onion | `OnionLab.py` | 8090/tcp | Tor |

## TCP (`TCPlab.py`)

TCP carries a stream of bytes, not distinct messages. The server appends what
`recv` returns to a buffer and, as long as the buffer contains a `\n`, it splits
off the first line and replies: this way several commands in a single segment
and one command split over two are handled the same way. The key-value store is
a dictionary shared by all connections, protected by a lock because each client
runs in its own thread.

**Flag:** `netsec{0n3_l1n3_4t_4_t1m3_7a0aeb30}`

## HTTP (`HTTPlab.py`)

Built on `http.server`, which already parses the requests and starts one thread
per client: the code only decides what to reply. `/echo` returns the decoded
`msg` parameter as JSON. `/notes` is a small REST resource where the lesson is in
the status codes: 201 on creation, 204 on deletion, 404 for a missing note or a
non-numeric id, 405 for an unsupported method, 415 for a wrong content type, 400
for malformed JSON.

**Flag:** `netsec{1m_4_t34p0t_418_e41d70f9}`

## HTTPS and mTLS (`HTTPSlab.py`)

The listening socket of `http.server` is wrapped by an `SSLContext`. The
self-signed certificate contains `server.netsec.lab` among the SANs, the name
the checker sends as SNI. A correct login saves a random token and returns it in
a `Secure`, `HttpOnly` cookie; `/me` looks for that token. Port 8444 uses a
second context that requires a client certificate signed by the course CA: the
other clients fail already in the handshake, before any HTTP request. `/whoami`
returns the CN of the client certificate.

**Flag:** `netsec{mTLS_wh0_4r3_y0u_ee0e24ab}`

## HTTP/3 (`HTTP3lab.py`)

QUIC is provided by `aioquic`. A single function answers all paths and is used
by both front ends: HTTPS over TCP, which announces `Alt-Svc: h3=":4433"`, and
HTTP/3 over UDP. For `/hash` the QUIC handler keeps a buffer for each stream id
and computes the SHA-256 when the stream ends: that is what keeps the parallel
requests on the same connection separate.

**Flag:** `netsec{UDP_bu7_w1th_f33l1ng5_25b2e623}`

## Onion (`OnionLab.py`)

Tor forwards the v3 onion service to a single HTTP server on port 8090. The onion
address and the VPN address reach the same process, so the token sent to `/claim`
via Tor is the same one read back from the VPN: the state is shared with nothing
else. The service and the client authorization are configured in Tor, in the
`torrc`:

```
HiddenServiceDir <service-folder>
HiddenServicePort 80 127.0.0.1:8090
```

The course public key (`netsec.auth`, from the attachments, included here) must be copied into
`<service-folder>/authorized_clients/`: from that moment a client without the
key is rejected. The `.onion` address is read in the `hostname` file of the same
folder.

**Flag:** `netsec{h1dd3n_bu7_n0t_f0rg0tt3n_39f03851}`

## How to start them

On Windows: `py <file>.py`. The certificates are **not** in the repo (private
keys are not published); they are regenerated with

```
py -m pip install cryptography
py Genera_certificato.py
```

which creates `server.key` and `server.crt` for `server.netsec.lab`, used by
`HTTPSlab.py` and `HTTP3lab.py`. The `server.crt` in this folder is the
certificate used for the lab; its private key is not published, so running the
script replaces it with a new pair. mTLS also uses `ca.crt`, the course CA from
the assignment's attachments, included here. For HTTP/3 you must open port
4433/udp in the firewall.
