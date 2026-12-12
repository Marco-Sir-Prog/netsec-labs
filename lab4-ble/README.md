# Lab 4 – Bluetooth Low Energy

Two exercises on BLE link-layer captures. Both scripts use `scapy`
(`pip install scapy`); each `capture-1.pcap` goes in the folder of its exercise.

## Ex. 1 – Reconstructing a fragmented log (`es1-gatt-log/`)

A phone downloads the history of two sensors; the flag is in the log of
`ENV-MeetingRoom`, sent in clear but split into many small notifications. The work
is therefore one of reassembly, and it requires a bit of BLE anatomy.

The advertising packets share a single access address (`0x8E89BED6`), but at
connection time the phone assigns a new 32-bit access address that accompanies
every packet of that connection. Isolating the conversation with the right sensor
thus reduces to filtering by its access address, `0xDA0E3CB8`, read from the
`CONNECT_IND`. Inside, only the *Handle Value Notifications* (opcode `0x1b`) on
the value handle `0x0027` of the *Log Data* characteristic matter: this discards
the temperature and the end-of-dump notification.

Each notification is a sequence number (2 bytes, little-endian) followed by a
piece of text. Since the pieces arrive out of order and some twice, indexing them
in a dictionary by sequence number sorts them and merges the duplicates with no
dedicated code. Concatenating the 67 sorted pieces reconstructs the log, and with
it the flag.

Run: `py ricostruisci_log.py` (with `capture-1.pcap` in the folder).

**Flag:** `netsec{bdeacc33c4e54e88aae85612a3edf6b5}`

## Ex. 2 – Opening a lock that mistakes a CRC for a MAC (`es2-smart-lock/`)

The lock does not use BLE pairing: it "protects" the commands inside the app, by
XORing every 11-byte frame with a fixed key. The frame is an opcode, a 2-byte
counter, the 4-byte challenge the lock sends on each connection and a CRC-32 of
those 7 bytes.

A fixed-key XOR is not encryption. Since `ciphertext = plaintext ⊕ key` and the
key is constant, every byte of plaintext we know reveals the corresponding byte
of key — and almost all the plaintext is known: the challenge travels in clear in
the lock's notification, the status opcode is always `0x00`, the counter is the
value just read plus one, and the CRC-32 is recomputed. This recovers the whole
key, `99 13 e6 87 20 70 99 db 19 81 ee` (done by `ricava_chiave.py`, which then
verifies that it reconstructs all the frames of the capture).

With the key, `smartlock_app.py` responds to the lock live over the "BLE over TCP"
bridge: for each new challenge it forges a valid "open" frame, with a counter
higher than any already seen — exactly what the vendor believed impossible. As the
flag says, a CRC is not a MAC: a checksum detects accidental errors but
authenticates nothing. `mock_lock.py` simulates the lock locally to try the app
without the VPN.

**Flag:** `netsec{cr32_1s_n0t_4_m4c_d3539f81}`
