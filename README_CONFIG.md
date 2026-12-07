# PKISquire CA Configuration Reference

This document describes all options available in `config.ini` for the PKISquire CA server.

---

## Edition Selection
- Runtime edition is controlled by environment variable `PIKACHU_EDITION`.
- Supported values: `community` (default), `enterprise`.
- This is not configured in `config.ini`.
- In `community`, enterprise-only routes/features are unavailable (return `404`).

Example:
```powershell
$env:PIKACHU_EDITION = "enterprise"
python app.py
```

---

## [DEFAULT]
- **SECRET_KEY**: Flask secret key for session security.
- **product_name**: Product name shown in the UI (default: `PKISquire CA`).
- **http_port**: HTTP port for unauthenticated OCSP (default: 80).
- **max_idle_time**: Maximum idle time before automatic logout (e.g., `10h`, `4d`, `20m`).
- **allow_self_registration**: Enable self-registration at `/users/register` (`true`/`false`).
- **show_legacy_paths**: Show legacy routes like `/x509_templates` (`true`/`false`). Requires admin role.
- **default_new_user_role**: Default role for newly onboarded users (`user` or `admin`). If missing or invalid, defaults to `user`.

## [LOGGING]
- **log_level**: Logging level (`TRACE`, `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`).
- **log_file**: Path to the log file.

## [CA]
- **mode**: Which subordinate CA to use by default (`EC` or `RSA`).
- **SUBCA_KEY_PATH_EC**: Path to EC sub-CA private key.
- **SUBCA_CERT_PATH_EC**: Path to EC sub-CA certificate.
- **CHAIN_FILE_PATH_EC**: Path to EC chain file.
- **SUBCA_KEY_PATH_RSA**: Path to RSA sub-CA private key.
- **SUBCA_CERT_PATH_RSA**: Path to RSA sub-CA certificate.
- **CHAIN_FILE_PATH_RSA**: Path to RSA chain file.
- **ROOT_CERT_PATH**: Path to root CA certificate.

## [VAULT]
- **enabled**: Enable HashiCorp Vault integration (`true`/`false`).
- **address**: Vault server address (e.g., `http://127.0.0.1:8200`).
- **role_id**: Vault AppRole ID (usually set via environment variable).
- **secret_id**: Vault AppRole Secret ID (usually set via environment variable).
- **pki_rsa_path**: Vault PKI mount path for RSA.
- **pki_ec_path**: Vault PKI mount path for EC.
- **transit_path**: Vault transit engine path for custom signing.
- **timeout**: Vault connection timeout (seconds).
- **retry_attempts**: Number of retry attempts for Vault connection.
- **verify_ssl**: Verify Vault server SSL certificate (`true`/`false`).
- **ca_cert_path**: Path to CA certificate for Vault SSL verification.
- **role_scep**: Vault role for SCEP operations.
- **role_est**: Vault role for EST operations.
- **role_default**: Vault role for default operations.

## [LDAP]
- **LDAP_HOST**: LDAP server address.
- **LDAP_PORT**: LDAP server port.
- **BASE_DN**: Base DN for LDAP queries.
- **PEOPLE_DN**: DN for people/users in LDAP.
- **ADMIN_DN**: DN for LDAP admin user.
- **ADMIN_PASSWORD**: Password for LDAP admin user.
- **enabled**: Enable LDAP integration (`true`/`false`).

## [SCEP]
- **enabled**: Enable SCEP protocol (`true`/`false`).
- **serial_file**: Path to file for SCEP serial persistence.
- **dump_dir**: Directory for raw SCEP request dumps.
- **challenge_password_enabled**: Enable challenge-password feature (`true`/`false`).
- **challenge_password_validity**: Validity period for challenge-passwords (e.g., `60m`, `2m`).
- **certificate_renewal_enabled**: Allow password-free SCEP renewal authenticated with an existing valid, unrevoked certificate issued by this CA and present in its database. Default `false`. Renewals must retain the subject and public key. The current SCEP RA policy determines the issued extensions, including SANs; CSR-requested extensions are not copied automatically. Restart the server after changing this setting.
- Successful renewals appear as **Renewed** events with old/new serials. Certificates show **Renewed from** / **Renewed to** links; the old certificate is retained and is not automatically revoked. Authentication/policy/signing failures appear as **Renewal failed** events; failures before a request can be identified remain in server logs. Rejected authentication events are recorded under `scep` for administrators rather than attributing them to an unverified user.
- On startup, the certificate schema adds `renewed_from_serial` automatically and recovers existing renewal relationships from recorded SCEP issuance events. The same upgrade is available through `python migrate_db.py`. Older renewal events retain their stored `create` type but display a **Renewed** badge.

## [OCSP]
- **hash_algorithm**: OCSP CertID hash algorithm (`sha1` or `sha256`). Use `sha1` for legacy client compatibility, `sha256` for stronger hashing.

## [HTTPS]
- **ssl_cert**: Path to HTTPS certificate.
- **ssl_key**: Path to HTTPS private key.
- **port**: HTTPS port (default: 443).

## [TRUSTED_HTTPS]
- **trusted_ssl_cert**: Path to trusted HTTPS certificate.
- **trusted_ssl_key**: Path to trusted HTTPS private key.
- **trusted_port**: Trusted HTTPS port (default: 4443).
- This listener requires a client certificate signed by the CA chain loaded by the server.
- Token-authenticated key material API routes (`/api/keys/<name>/private`, `/api/keys/<name>/public`) also work on this listener and benefit from mTLS when used here.

Both HTTPS listeners use the process OpenSSL configuration for TLS groups. On Rocky Linux, Pikachu automatically loads `pki-https/openssl-mlkem.cnf` when `OPENSSL_CONF` is not already set and the system OpenSSL config exists. The overlay retains the system crypto-policy settings and prefers `X25519MLKEM768`, followed by `X25519`, `secp256r1`, and `secp384r1`. Restart Pikachu after changing the config. If `OPENSSL_CONF` is set externally, that config must provide the same `Groups` setting.

## [HYBRID_KEM]

Optional, experimental key-generation support. Leave this section absent to disable it. The configuration must load a compatible OQS provider with KEM PEM encoders and prefer that provider. Set an absolute path and the same OIDs used to create and decode the keys:

```ini
[HYBRID_KEM]
openssl_conf = /home/rocky/certs/hybrid-experiment.cnf
OQS_OID_X25519MLKEM768 = 2.25.249891656890319259746796300649352350223
OQS_OID_SECP256R1MLKEM768 = 2.25.211579397656979939408431120965633249080
OQS_OID_SECP384R1MLKEM1024 = 2.25.62069763337425767115191407210898939334
```

These example OIDs are specific to the experimental setup; retain the exact values, provider and configuration needed to decode saved keys, including after restarts and upgrades. These are experimental, provider-specific encodings: portability, standard certificate support, FIPS validation and CNSA compliance are not established. The keys cannot sign CSRs and are not the ephemeral key shares generated by TLS handshakes. Restart Pikachu after changes. Hybrid key operations use this configuration only in their OpenSSL subprocesses; it does not change listener TLS configuration.
The Inspect page recognizes PEM keys with these configured OIDs and uses the same isolated provider. Classical key formats such as OpenSSH, PKCS1 and SEC1 are not available for these experimental keys.

## [CNSA_HTTPS]
Add this section if it is not present in your local `config.ini`:

```ini
[CNSA_HTTPS]
enabled = false
port = 4444
server_name = pikachu-ca.rnd.rad.com
ssl_cert = pki-https/cnsa.crt
ssl_key = pki-https/cnsa.key
intermediate_cert = pki-https/cnsa-ca-sub.crt
root_cert = pki-https/cnsa-ca-root.crt
```

- **enabled**: Start the separate listener process when Pikachu starts. Default `false`.
- **port**: Listener port, distinct from the other listeners.
- **server_name**: DNS name to verify against the server certificate.
- **ssl_cert**, **ssl_key**: Server certificate and matching private key.
- **intermediate_cert**, **root_cert**: Issuer certificate and trusted root for startup verification.

Paths may be absolute or relative to the project root. With `enabled = true`, Pikachu starts a separate Python process using `pki-https/openssl-cnsa.cnf`. It requires Rocky Linux's system OpenSSL configuration and a Python TLS library supporting ML-KEM-1024 and ML-DSA-87. It checks the certificate chain and key, and runs positive and negative local handshake tests before listening. Startup failure is logged and leaves port 4444 closed; the existing listeners are unaffected. Restart Pikachu after configuration changes.

The listener uses TLS 1.3, ML-KEM-1024, ML-DSA-87 handshake signatures and `TLS_AES_256_GCM_SHA384`. It does not require client certificates. The supplied RSA intermediate and ECDSA root make this a **transitional test listener, not CNSA 2.0 compliant**. The client must support ML-DSA and accept the classical signatures in this certificate chain. A compliant chain, certificate profile, revocation and validated cryptographic modules require separate verification.

The separate process has independent in-memory state, including PSK rotation history and login/LDAP caches. To avoid competing log rotations, it writes to a separate file with `-cnsa` added before the configured log file extension (for example, `logs/server-cnsa.log`). Its OpenSSL TLS policy also applies to outgoing TLS connections from that process; Vault or other external integrations using classical-only TLS may fail. Control access to the existing listeners separately if users must not bypass port 4444.

On the deployment host, verify the expected connection and inspect its negotiated parameters:

```bash
openssl s_client -connect pikachu-ca.rnd.rad.com:4444 -servername pikachu-ca.rnd.rad.com -tls1_3 -groups MLKEM1024 -sigalgs mldsa87:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp256r1_sha256 -ciphersuites TLS_AES_256_GCM_SHA384 -CAfile pki-https/cnsa-ca-root.crt -verify_hostname pikachu-ca.rnd.rad.com -verify_return_error -brief
```

The reported peer signature must be ML-DSA-87. Also verify that connections offering only a classical group, another cipher or a classical handshake signature fail.

Enterprise PQC key generation shows ML-DSA and ML-KEM algorithms advertised by the active OpenSSL providers. ML-KEM keys are for encapsulation and cannot sign a CSR. The hybrid TLS groups are negotiated by TLS and are not CA signing keys.

## [PATHS]
- **crl_path**: Path to CRL file.
- **server_ext_cfg**: Path to server extension config file.
- **validity_conf**: Path to validity config file.
- **db_path**: Path to SQLite database file.

---

For any option not listed here, see comments in `config.ini` or ask for further details.


