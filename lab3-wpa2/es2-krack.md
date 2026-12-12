# Lab 3 – Es. 2 · Leggere la password riusando un keystream (KRACK)

Qui la passphrase è lunga e casuale: non si cracca. L'attacco non prende di mira la
cifratura ma la macchina a stati dell'handshake, ed è il KRACK descritto da Vanhoef nel
2017. L'obiettivo è leggere la password di login di un dipendente, che costituisce la flag.

CCMP è AES in counter mode: il suo keystream dipende dalla chiave temporale (TK),
dall'indirizzo del trasmettitore e da un *packet number* a 48 bit che parte da 1 quando la
chiave viene installata e non deve mai ripetersi. Il messaggio 3 dell'handshake installa
la chiave; se l'access point non riceve il messaggio 4, lo ritrasmette, e un client
vulnerabile reinstalla la stessa chiave riazzerando il packet number. Da quel momento il
client cifra frame nuovi con keystream che ha già usato.

Il riuso del keystream è fatale, perché per due testi cifrati con lo stesso keystream vale
`C1 ⊕ C2 = P1 ⊕ P2`: conoscere un chiaro svela l'altro. E un chiaro lo conosciamo: poco
prima dell'attacco la vittima aveva caricato il modulo spese pubblico (`expense-form.txt`).
Facendo lo XOR dei due frame cifrati che riusano lo stesso packet number con quel modulo
noto si ricostruisce l'altro frame — la richiesta di login — e con esso la password. La
lezione è che il difetto sta nel protocollo, non in CCMP, e si chiude con la patch lato
client, che rifiuta di reinstallare una chiave già in uso.

Dei due frame che riusano il packet number, i corpi cifrati vanno esportati da Wireshark
(campo `data.data`) e lo XOR si fa in Python; `krack_xor.py`, in questa cartella, tiene
conto del fatto che i primi 48 byte sono header e che gli ultimi 8 sono il MIC.

**Come trovare la coppia.** Si cerca il messaggio 3 ritrasmesso (stesso
`wlan_rsna_eapol.keydes.replay_counter`) e, per lo stesso `wlan.ta`, due frame dati
protetti con lo stesso `wlan.ccmp.extiv` (il packet number).

**Flag:** `netsec{ea5b7700e9fe31f78d52e11d46f88a21}` (utente `g.bianchi`)
