"""
Utility functions for OpenSSL operations with optional oqsprovider support.
"""
import subprocess
import functools
import os
import re

# Global cache for provider availability
_OQSPROVIDER_AVAILABLE = None

HYBRID_KEM_ALGORITHMS = {
    "x25519mlkem768": "OQS_OID_X25519MLKEM768",
    "secp256r1mlkem768": "OQS_OID_SECP256R1MLKEM768",
    "secp384r1mlkem1024": "OQS_OID_SECP384R1MLKEM1024",
}


def hybrid_kem_environment(config):
    """Build an isolated OpenSSL environment for experimental hybrid keys."""
    config_path = config.get("HYBRID_KEM_OPENSSL_CONF", "").strip()
    if not config_path:
        return None
    if not os.path.isfile(config_path):
        raise ValueError(f"Hybrid KEM OpenSSL config not found: {config_path}")
    env = os.environ.copy()
    env["OPENSSL_CONF"] = config_path
    for name in HYBRID_KEM_ALGORITHMS.values():
        oid = config.get(name, "").strip()
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", oid):
            raise ValueError(f"Missing or invalid hybrid KEM OID: {name}")
        env[name] = oid
    return env


def check_hybrid_kem_export(algorithm, env):
    """Verify that the configured provider can generate and export a PEM key pair."""
    providers = ["-provider", "default", "-provider", "oqsprovider"]
    private = subprocess.run(
        ["openssl", "genpkey", "-algorithm", algorithm, *providers],
        capture_output=True, check=True, timeout=30, env=env,
    )
    public = subprocess.run(
        ["openssl", "pkey", "-pubout", *providers],
        input=private.stdout, capture_output=True, check=True, timeout=30, env=env,
    )
    if b"-----BEGIN PRIVATE KEY-----" not in private.stdout or b"-----BEGIN PUBLIC KEY-----" not in public.stdout:
        raise ValueError(f"Hybrid KEM PEM export failed for {algorithm}")


def cnsa_listener_enabled(config, logger):
    try:
        return config.getboolean("CNSA_HTTPS", "enabled", fallback=False)
    except ValueError as exc:
        logger.error("Invalid CNSA_HTTPS.enabled; listener disabled: %s", exc)
        return False


def check_oqsprovider_available():
    """
    Check if oqsprovider is available in OpenSSL.
    Result is cached after first check.
    """
    global _OQSPROVIDER_AVAILABLE
    
    if _OQSPROVIDER_AVAILABLE is not None:
        return _OQSPROVIDER_AVAILABLE
    
    try:
        # Try to list providers
        result = subprocess.run(
            ["openssl", "list", "-providers"],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        # Check if oqsprovider is in the output
        _OQSPROVIDER_AVAILABLE = "oqsprovider" in result.stdout.lower()
        
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        _OQSPROVIDER_AVAILABLE = False
    
    return _OQSPROVIDER_AVAILABLE


def get_provider_args():
    """
    Get the provider arguments to add to OpenSSL commands if oqsprovider is available.
    Returns a list of arguments to insert into OpenSSL commands.
    """
    if check_oqsprovider_available():
        return ["-provider", "default", "-provider", "oqsprovider"]
    return []

@functools.lru_cache(maxsize=1)
def get_available_key_algorithms():
    """Return algorithm identifiers advertised by the active key managers."""
    cmd = ["openssl", "list", "-key-managers"]
    cmd.extend(get_provider_args())
    result = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=10)
    algorithms = set()
    for line in result.stdout.splitlines():
        if "IDs:" in line:
            identifiers = line.split("IDs:", 1)[1].split("@", 1)[0]
            algorithms.update(token.lower() for token in re.findall(r"[A-Za-z0-9_.-]+", identifiers))
    return algorithms


def build_openssl_command(base_cmd, use_provider=True):
    """
    Build an OpenSSL command with optional provider arguments.
    
    Args:
        base_cmd: List of command arguments (e.g., ["openssl", "x509", "-in", "cert.pem"])
        use_provider: Whether to add provider args if available (default: True)
    
    Returns:
        Complete command list with provider args inserted if available
    """
    if not use_provider or not check_oqsprovider_available():
        return base_cmd
    
    # Insert provider args after "openssl" command
    if len(base_cmd) > 1 and base_cmd[0] == "openssl":
        return [base_cmd[0]] + get_provider_args() + base_cmd[1:]
    
    return base_cmd


def is_pqc_available():
    """
    Check if PQC (Post-Quantum Cryptography) key types are available.
    This is an alias for check_oqsprovider_available() for clearer semantics.
    
    Returns:
        bool: True if PQC algorithms can be used, False otherwise
    """
    return check_oqsprovider_available()


def reset_provider_cache():
    """
    Reset the cached provider availability check.
    Useful for testing or if OpenSSL configuration changes.
    """
    global _OQSPROVIDER_AVAILABLE
    _OQSPROVIDER_AVAILABLE = None
    get_available_key_algorithms.cache_clear()
