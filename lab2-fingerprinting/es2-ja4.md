# Lab 2 – Ex. 2 · Recognizing the application from its ClientHello (JA4)

In this capture everything after the TLS handshake is encrypted, and the PCs also
browse with their browsers: the source address is no longer enough. The question
— which connections belong to the malware — must be solved by recognizing the
*application* that generated the traffic, not the machine. It is possible because
every TLS library builds its ClientHello in a characteristic way, in the choice
and order of cipher suites, extensions, signature algorithms and ALPN.

JA4 summarizes this message in a fingerprint of the form `a_b_c`: a first part
with, among other fields, the TLS version and the number of ciphers and
extensions, then a hash of the sorted cipher suites and a hash of the sorted
extensions followed by the signature algorithms. Two measures make it robust. The
GREASE values, inserted at random by clients to keep servers tolerant, are
ignored; and the sorting makes the fingerprint stable even with recent browsers
that shuffle the extensions on every connection — exactly the reason why the old
JA3, order-sensitive, is no longer reliable.

The only known connection, the one to the C2 domain `syncbridge.example`,
provides the malware's JA4; searching for that fingerprint in the capture leaves
exactly its 8 connections. The exercise warns against a shortcut: the `a` and `b`
parts of the fingerprint coincide with those of Chrome, so filtering on them
alone would drag in over a hundred browser connections. Only the complete
fingerprint isolates the malware. The first label of each connection's SNI, in
capture order, composes the token.

**Wireshark filters used.** Find the C2, read its JA4 and filter on it:

```
tls.handshake.extensions_server_name contains "syncbridge"
tls.handshake.ja4 == "t13d1516h2_8daaf6152771_9829734ff3cf"
```

The SNI of each connection is brought into the list with *Apply as Column* on
*Server Name*; the proof of the trap is `tls.handshake.ja4 contains
"t13d1516h2_8daaf6152771"`, which returns 143 packets.

**Flag:** `netsec{680f645c7411bde580fb4331d0366677c3985cbac6eb91d2}`
