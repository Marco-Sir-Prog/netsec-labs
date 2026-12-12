# =====================================================================
#  Genera_certificato.py — crea server.key e server.crt (self-signed)
#
#  Si esegue una volta, prima di avviare HTTPSlab.py o HTTP3lab.py:
#      py -m pip install cryptography
#      py Genera_certificato.py
#
#  Un certificato X.509 lega una chiave pubblica a un nome, per un
#  periodo di validità, con la firma di chi lo emette. "Self-signed"
#  significa che soggetto ed emittente coincidono e che la firma è fatta
#  con la chiave privata dello stesso certificato: nessuna CA garantisce
#  per lui, quindi un client lo accetta solo se lo conosce già.
#
#  Il nome verificato dai client è quello nei Subject Alternative Name,
#  non il Common Name. Il checker si collega all'IP della VPN ma chiede
#  server.netsec.lab (SNI) e controlla che quel nome sia tra i SAN.
# =====================================================================

import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

NOME = "server.netsec.lab"

# Coppia di chiavi RSA a 2048 bit.
chiave = rsa.generate_private_key(public_exponent=65537, key_size=2048)

# Soggetto ed emittente sono lo stesso nome: è ciò che rende il
# certificato self-signed.
nome = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NOME)])

adesso = datetime.datetime.now(datetime.timezone.utc)

certificato = (
    x509.CertificateBuilder()
    .subject_name(nome)
    .issuer_name(nome)
    .public_key(chiave.public_key())
    .serial_number(x509.random_serial_number())
    # La consegna chiede un certificato "currently valid". L'inizio è
    # anticipato di un giorno per tollerare orologi non allineati.
    .not_valid_before(adesso - datetime.timedelta(days=1))
    .not_valid_after(adesso + datetime.timedelta(days=365))
    # Requisito dell'esercizio: server.netsec.lab tra i nomi DNS del SAN.
    .add_extension(x509.SubjectAlternativeName([x509.DNSName(NOME)]), critical=False)
    .sign(chiave, hashes.SHA256())
)

# Chiave privata in PEM, non cifrata: il server deve poterla leggere
# all'avvio senza password. Proprio per questo non va mai pubblicata
# (il .gitignore del repository la esclude).
with open("server.key", "wb") as f:
    f.write(chiave.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))

with open("server.crt", "wb") as f:
    f.write(certificato.public_bytes(serialization.Encoding.PEM))

print("Creati server.key e server.crt per", NOME)
