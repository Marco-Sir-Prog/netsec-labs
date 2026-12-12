# Lab 4 – Bluetooth Low Energy

Due esercizi su catture del link layer BLE. Entrambi gli script usano `scapy`
(`pip install scapy`); ogni `capture-1.pcap` va nella cartella del suo esercizio.

## Es. 1 – Ricostruire un log frammentato (`es1-gatt-log/`)

Un telefono scarica lo storico di due sensori; la flag è nel log di `ENV-MeetingRoom`,
inviato in chiaro ma spezzato in tante piccole notifiche. Il lavoro è quindi di
ricomposizione, e richiede un po' di anatomia del BLE.

I pacchetti di advertising condividono un unico access address (`0x8E89BED6`), ma all'atto
della connessione il telefono assegna un nuovo access address a 32 bit che accompagna ogni
pacchetto di quella connessione. Isolare la conversazione con il sensore giusto si riduce
perciò a filtrare per il suo access address, `0xDA0E3CB8`, letto dal `CONNECT_IND`.
All'interno contano solo le *Handle Value Notification* (opcode `0x1b`) sul value handle
`0x0027` della caratteristica *Log Data*: così si scartano la temperatura e la notifica di
fine scarico.

Ogni notifica è un numero di sequenza (2 byte, little-endian) seguito da un pezzo di testo.
Poiché i pezzi arrivano fuori ordine e alcuni due volte, indicizzarli in un dizionario per
numero di sequenza li ordina e fa coincidere i duplicati senza codice apposito.
Concatenando i 67 pezzi ordinati si ricostruisce il log, e con esso la flag.

Esecuzione: `py ricostruisci_log.py` (con `capture-1.pcap` nella cartella).

**Flag:** `netsec{bdeacc33c4e54e88aae85612a3edf6b5}`

## Es. 2 – Aprire una serratura che scambia un CRC per un MAC (`es2-smart-lock/`)

La serratura non usa il pairing BLE: "protegge" i comandi dentro l'app, mettendo in XOR
ogni frame di 11 byte con una chiave fissa. Il frame è un opcode, un contatore a 2 byte, la
challenge di 4 byte che la serratura invia a ogni connessione e un CRC-32 di quei 7 byte.

Uno XOR a chiave fissa non è cifratura. Poiché `cifrato = chiaro ⊕ chiave` e la chiave è
costante, ogni byte di chiaro che conosciamo rivela il corrispondente byte di chiave — e
quasi tutto il chiaro è noto: la challenge viaggia in chiaro nella notifica della
serratura, l'opcode di stato è sempre `0x00`, il contatore è il valore appena letto più
uno, e il CRC-32 si ricalcola. Questo recupera l'intera chiave,
`99 13 e6 87 20 70 99 db 19 81 ee` (lo fa `ricava_chiave.py`, che poi verifica di
ricostruire tutti i frame della cattura).

Con la chiave, `smartlock_app.py` risponde alla serratura dal vivo sul bridge "BLE over
TCP": per ogni nuova challenge forgia un frame "apri" valido, con un contatore più alto di
qualunque già visto — esattamente ciò che il vendor credeva impossibile. Come dice la flag,
un CRC non è un MAC: un checksum rileva errori accidentali ma non autentica nulla.
`mock_lock.py` simula la serratura in locale per provare l'app senza la VPN.

**Flag:** `netsec{cr32_1s_n0t_4_m4c_d3539f81}`
