"""Separate transitional TLS listener; launched by app.py with its own OpenSSL policy."""

import configparser
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path


ROOT = Path(__file__).resolve().parent
POLICY = ROOT / "pki-https" / "openssl-cnsa.cnf"
CIPHER = "TLS_AES_256_GCM_SHA384"
SIGNATURES = "mldsa87:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp256r1_sha256"


def _configured_path(config, option):
    value = config.get("CNSA_HTTPS", option).strip()
    if not value:
        raise ValueError(f"CNSA_HTTPS.{option} is required")
    path = Path(value)
    if not path.is_absolute():
        path = ROOT / path
    if not path.is_file():
        raise ValueError(f"CNSA_HTTPS.{option} does not exist: {path}")
    return path


def create_context(config):
    cert = _configured_path(config, "ssl_cert")
    key = _configured_path(config, "ssl_key")
    intermediate = _configured_path(config, "intermediate_cert")
    root = _configured_path(config, "root_cert")
    server_name = config.get("CNSA_HTTPS", "server_name").strip()
    if not server_name:
        raise ValueError("CNSA_HTTPS.server_name is required")

    try:
        subprocess.run(
            ["openssl", "verify", "-purpose", "sslserver", "-verify_hostname", server_name,
             "-CAfile", str(root), "-untrusted", str(intermediate), str(cert)],
            check=True, capture_output=True, text=True, timeout=15,
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"CNSA server certificate verification failed: {exc.stderr.strip()}") from exc
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.options |= ssl.OP_NO_TICKET
    context.num_tickets = 0
    with tempfile.TemporaryDirectory(prefix="cnsa-chain-") as directory:
        chain_file = Path(directory) / "chain.pem"
        chain_file.write_bytes(cert.read_bytes().rstrip() + b"\n" + intermediate.read_bytes())
        context.load_cert_chain(str(chain_file), str(key))
    tls13_ciphers = {item["name"] for item in context.get_ciphers() if item["protocol"] == "TLSv1.3"}
    if tls13_ciphers != {CIPHER}:
        raise RuntimeError(f"CNSA TLS cipher policy was not applied: {sorted(tls13_ciphers)}")
    return context


def _probe(context, server_name, group, cipher, signatures):
    result = {}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(10)

        def accept():
            try:
                connection, _ = listener.accept()
                connection.settimeout(10)
                with connection:
                    with context.wrap_socket(connection, server_side=True) as tls:
                        result["cipher"] = tls.cipher()[0]
                        result["version"] = tls.version()
                        tls.unwrap().close()
            except (OSError, ssl.SSLError) as exc:
                result["error"] = exc

        thread = threading.Thread(target=accept, daemon=True)
        thread.start()
        try:
            process = subprocess.run(
                ["openssl", "s_client", "-connect", f"127.0.0.1:{listener.getsockname()[1]}",
                 "-servername", server_name, "-tls1_3", "-groups", group,
                 "-ciphersuites", cipher, "-sigalgs", signatures, "-brief"],
                input=b"", capture_output=True, timeout=15,
            )
        finally:
            thread.join(timeout=12)
        if thread.is_alive():
            raise RuntimeError("CNSA TLS self-test did not complete")
    return result, process


def verify_tls_policy(context, server_name):
    result, process = _probe(context, server_name, "MLKEM1024", CIPHER, SIGNATURES)
    if process.returncode or result.get("version") != "TLSv1.3" or result.get("cipher") != CIPHER:
        raise RuntimeError(f"CNSA TLS positive self-test failed: {result.get('error', process.stderr.decode(errors='replace'))}")

    checks = [
        ("classical group", "X25519", CIPHER, SIGNATURES,
         ("NO_SUITABLE_KEY_SHARE", "NO_SHARED_GROUP", "NO_SUITABLE_GROUPS")),
        ("wrong cipher", "MLKEM1024", "TLS_AES_128_GCM_SHA256", SIGNATURES,
         ("NO_SHARED_CIPHER",)),
        ("classical signature", "MLKEM1024", CIPHER, "rsa_pss_rsae_sha256",
         ("NO_SUITABLE_SIGNATURE_ALGORITHM", "NO_SHARED_SIGNATURE_ALGORITHMS",
          "NO_SUITABLE_SIGNATURE_SCHEME")),
    ]
    for label, group, cipher, signatures, expected_errors in checks:
        result, process = _probe(context, server_name, group, cipher, signatures)
        error = result.get("error")
        reason = getattr(error, "reason", "") or ""
        if process.returncode == 0 or not any(name in reason for name in expected_errors):
            raise RuntimeError(f"CNSA TLS self-test did not reject {label}: {error or process.stderr.decode(errors='replace')}")


def _watch_parent(parent_pid):
    while True:
        threading.Event().wait(5)
        if os.getppid() != parent_pid:
            os._exit(1)


def main():
    if Path(os.environ.get("OPENSSL_CONF", "")).resolve() != POLICY:
        raise RuntimeError("CNSA listener must be launched by app.py with its dedicated OpenSSL policy")
    if not Path("/etc/pki/tls/openssl.cnf").is_file():
        raise RuntimeError("CNSA listener requires the Rocky Linux OpenSSL system configuration")
    parent_pid = int(os.environ.get("CNSA_PARENT_PID", "0"))
    if parent_pid <= 1 or os.getppid() != parent_pid:
        raise RuntimeError("CNSA listener parent process is unavailable")
    config = configparser.ConfigParser(interpolation=None)
    with (ROOT / "config.ini").open(encoding="utf-8") as file:
        config.read_file(file)
    if not config.getboolean("CNSA_HTTPS", "enabled", fallback=False):
        raise RuntimeError("CNSA_HTTPS is disabled")
    port = config.getint("CNSA_HTTPS", "port")
    if not 1 <= port <= 65535 or port in {
        config.getint("HTTPS", "port"), config.getint("TRUSTED_HTTPS", "trusted_port"),
        config.getint("DEFAULT", "http_port", fallback=80),
    }:
        raise ValueError("CNSA_HTTPS.port must be valid and distinct from the existing HTTPS ports")
    context = create_context(config)
    verify_tls_policy(context, config.get("CNSA_HTTPS", "server_name").strip())

    import app as application

    application.init_vault_client()
    if os.getppid() != parent_pid:
        raise RuntimeError("CNSA listener parent process exited during startup")
    threading.Thread(target=_watch_parent, args=(parent_pid,), daemon=True).start()
    application.app.logger.warning(
        "Starting transitional CNSA HTTPS on port %s; the current CA chain is not necessarily CNSA-compliant",
        port,
    )
    application.app.run(host="0.0.0.0", port=port, ssl_context=context, use_reloader=False, use_debugger=False)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, configparser.Error, subprocess.SubprocessError) as exc:
        print(f"Transitional CNSA HTTPS listener did not start: {exc}", file=sys.stderr)
        sys.exit(1)
