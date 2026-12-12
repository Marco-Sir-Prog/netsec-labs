# =====================================================================
#  Genera_certificato.py — creates server.key and server.crt (self-signed)
#
#  Run once, before starting HTTPSlab.py or HTTP3lab.py:
#      py -m pip install cryptography
#      py Genera_certificato.py
#
#  An X.509 certificate binds a public key to a name, for a validity
#  period, with the signature of whoever issues it. "Self-signed" means
#  that subject and issuer are the same and that the signature is made
#  with the private key of the certificate itself: no CA vouches for
#  it, so a client accepts it only if it already knows it.
#
#  The name verified by clients is the one in the Subject Alternative
#  Name, not the Common Name. The checker connects to the VPN IP but
#  asks for server.netsec.lab (SNI) and checks that this name is among
#  the SANs.
# =====================================================================

import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

NAME = "server.netsec.lab"

# 2048-bit RSA key pair.
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

# Subject and issuer are the same name: this is what makes the
# certificate self-signed.
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAME)])

now = datetime.datetime.now(datetime.timezone.utc)

cert = (
    x509.CertificateBuilder()
    .subject_name(name)
    .issuer_name(name)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    # The assignment asks for a "currently valid" certificate. The start
    # is moved back by one day to tolerate clocks that are out of sync.
    .not_valid_before(now - datetime.timedelta(days=1))
    .not_valid_after(now + datetime.timedelta(days=365))
    # Exercise requirement: server.netsec.lab among the SAN DNS names.
    .add_extension(x509.SubjectAlternativeName([x509.DNSName(NAME)]), critical=False)
    .sign(key, hashes.SHA256())
)

# Private key in PEM, unencrypted: the server must be able to read it
# at startup without a password. For this very reason it must never be
# published (the repository's .gitignore excludes it).
with open("server.key", "wb") as f:
    f.write(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))

with open("server.crt", "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))

print("Created server.key and server.crt for", NAME)
