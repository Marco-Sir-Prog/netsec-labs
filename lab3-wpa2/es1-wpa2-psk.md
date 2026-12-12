# Lab 3 – Es. 1 · Recuperare la passphrase WPA2 e decifrare il traffico

La rete `Acme-WiFi` usa WPA2-Personal: dopo il *four-way handshake* ogni frame è cifrato
con CCMP, e per leggere il traffico serve la passphrase. La si recupera offline, senza
toccare la rete, sfruttando la struttura dell'handshake.

Dalla passphrase si deriva la PMK come `PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)`:
l'SSID fa da salt, perciò un handshake è legato alla sua rete. Dalla PMK, dai due nonce e
dagli indirizzi MAC si ricava la PTK, e il messaggio 2 dell'handshake porta un MIC
calcolato con parte di essa. Una passphrase candidata è quella giusta quando riproduce
quel MIC: è il classico attacco a dizionario, interamente offline. Ciò che qui lo rende
banale è la policy IT, che impone passphrase nella forma `Acme` seguito da sei cifre:
appena 10^6 possibilità.

Dall'handshake della stazione `8c:85:90:49:f8:a2` (quella che poi genera traffico dati),
`hashcat` in modalità 22000 con la maschera `Acme?d?d?d?d?d?d` restituisce `Acme856402`.
Fornita a Wireshark come chiave `wpa-pwd`, permette allo strumento di ricostruire la PTK
di ogni stazione di cui ha visto l'handshake e di decifrarne il traffico. Il traffico in
chiaro verso l'intranet contiene diverse risposte-esca in esadecimale, ma la flag viaggia
in un `POST /api/notes`: è lì, e solo lì.

Vale la pena notare l'avvertenza della consegna: non tutti gli handshake nella cattura
appartengono alla rete giusta, e non tutti terminano con una stazione associata. Scegliere
l'handshake sbagliato porta a una passphrase che non decifra nulla.

**Strumenti e comandi usati.**

```
hcxpcapngtool capture-1.pcap -o acme.22000
hashcat.exe -m 22000 -a 3 acme.22000 Acme?d?d?d?d?d?d
```

In Wireshark: *Preferences → Protocols → IEEE 802.11 → Decryption keys*, chiave `wpa-pwd`
con valore `Acme856402:Acme-WiFi`.

**Flag:** `netsec{7999a2a8936263437d330471f8b2bfe4}`
