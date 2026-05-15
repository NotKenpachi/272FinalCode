"""
Generate a self-signed CA plus server and client certificates for mTLS.

Output (written to ./certs/):
  ca.crt          — CA certificate (shared trust anchor)
  server.key      — server private key
  server.crt      — server certificate signed by CA
  client.key      — client private key
  client.crt      — client certificate signed by CA
"""

import datetime
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

CERTS_DIR = os.path.join(os.path.dirname(__file__), "certs")
KEY_SIZE = 2048
VALIDITY_DAYS = 365


def _new_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE)


def _save_key(key, path: str) -> None:
    with open(path, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))


def _save_cert(cert, path: str) -> None:
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def _name(cn: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CMPE272-SecureTransfer"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def generate_ca():
    key = _new_key()
    name = _name("CMPE272-CA")
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now())
        .not_valid_after(_now() + datetime.timedelta(days=VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def generate_leaf(cn: str, ca_key, ca_cert, is_server: bool):
    key = _new_key()
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now())
        .not_valid_after(_now() + datetime.timedelta(days=VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    if is_server:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").IPv4Address("127.0.0.1"))]),
            critical=False,
        )
    cert = builder.sign(ca_key, hashes.SHA256())
    return key, cert


def main():
    os.makedirs(CERTS_DIR, exist_ok=True)

    print("Generating CA key and certificate...")
    ca_key, ca_cert = generate_ca()
    _save_key(ca_key, os.path.join(CERTS_DIR, "ca.key"))
    _save_cert(ca_cert, os.path.join(CERTS_DIR, "ca.crt"))

    print("Generating server key and certificate...")
    srv_key, srv_cert = generate_leaf("server", ca_key, ca_cert, is_server=True)
    _save_key(srv_key, os.path.join(CERTS_DIR, "server.key"))
    _save_cert(srv_cert, os.path.join(CERTS_DIR, "server.crt"))

    print("Generating client key and certificate...")
    cli_key, cli_cert = generate_leaf("client", ca_key, ca_cert, is_server=False)
    _save_key(cli_key, os.path.join(CERTS_DIR, "client.key"))
    _save_cert(cli_cert, os.path.join(CERTS_DIR, "client.crt"))

    print(f"Done. Certificates written to '{CERTS_DIR}'.")


if __name__ == "__main__":
    main()
