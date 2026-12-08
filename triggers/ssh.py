import asyncio
import logging
import threading
import time

import paramiko

logger = logging.getLogger("BearTrap")
logging.getLogger("paramiko").setLevel(logging.CRITICAL)

# Lists Paramiko can actually negotiate. Anything else in the config is skipped.
_RSA_NAMES = ("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512")
_ECDSA_BITS = {
    "ecdsa-sha2-nistp256": 256,
    "ecdsa-sha2-nistp384": 384,
    "ecdsa-sha2-nistp521": 521,
}

_DEFAULT_KEX = (
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group16-sha512",
)
_DEFAULT_CIPHERS = (
    "aes128-ctr",
    "aes256-ctr",
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
)
_DEFAULT_MACS = (
    "hmac-sha2-256",
    "hmac-sha2-512",
)
_DEFAULT_HOST_KEYS = (
    "rsa-sha2-512",
    "rsa-sha2-256",
)
_DEFAULT_COMPRESSION = ("none",)


class _SshAuth(paramiko.ServerInterface):
    """Banner plus auth callbacks. A password or key is a login attempt."""

    def __init__(self, auth_banner: str):
        self.attempted = threading.Event()
        self._auth_banner = auth_banner

    def get_banner(self):
        if not self._auth_banner:
            return (None, None)
        text = self._auth_banner.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")
        if not text.endswith("\r\n"):
            text += "\r\n"
        return (text, "en-US")

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_none(self, username):
        # OpenSSH asks for "none" before the user types anything.
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        self.attempted.set()
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.attempted.set()
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


class SSHTrigger:
    def __init__(self, config: dict, alert_callback):
        self.host = config.get("host", "0.0.0.0")
        self.port = config.get("port", 22)
        self.ban_on_nmap = config.get("ban_on_nmap", False)
        self.alert_callback = alert_callback
        self.auth_banner = str(config.get("auth_banner", "Ubuntu 22.04 LTS"))
        self.version = self._version_string(config.get("banner", "SSH-2.0-OpenSSH_8.9p1"))

        self.kex = self._filter(config.get("kex", _DEFAULT_KEX), paramiko.Transport._preferred_kex, "kex")
        self.ciphers = self._filter(config.get("ciphers", _DEFAULT_CIPHERS), paramiko.Transport._preferred_ciphers, "ciphers")
        self.macs = self._filter(config.get("macs", _DEFAULT_MACS), paramiko.Transport._preferred_macs, "macs")
        self.compression = self._filter(
            config.get("compression", _DEFAULT_COMPRESSION),
            paramiko.Transport._preferred_compression,
            "compression",
        )
        host_keys = self._filter(
            config.get("host_keys", _DEFAULT_HOST_KEYS),
            paramiko.Transport._preferred_keys,
            "host_keys",
        )
        if not host_keys:
            host_keys = self._filter(_DEFAULT_HOST_KEYS, paramiko.Transport._preferred_keys, "host_keys")
        self._server_keys, self.host_keys = self._make_keys(
            host_keys or ("rsa-sha2-512", "rsa-sha2-256")
        )

    def _version_string(self, banner: str) -> str:
        text = str(banner).replace("\r", "").replace("\n", "").strip()
        if not text.startswith("SSH-"):
            text = "SSH-2.0-" + text
        return text

    def _filter(self, requested, supported, label: str):
        if requested is None:
            return None
        if isinstance(requested, str):
            requested = [requested]
        supported_set = set(supported)
        chosen = []
        unknown = []
        for name in requested:
            name = str(name).strip()
            if not name:
                continue
            if name in supported_set and name not in chosen:
                chosen.append(name)
            elif name not in supported_set:
                unknown.append(name)
        if unknown:
            logger.warning(f"SSH {label} not supported by Paramiko and ignored: {', '.join(unknown)}")
        if not chosen:
            logger.warning(f"SSH {label}: no usable algorithms, Paramiko defaults will be offered")
            return None
        return tuple(chosen)

    def _make_keys(self, host_keys):
        keys = []
        offered = []
        rsa_names = [name for name in host_keys if name in _RSA_NAMES]
        if rsa_names:
            keys.append(paramiko.RSAKey.generate(2048))
            offered.extend(rsa_names)
        if "ssh-ed25519" in host_keys:
            keys.append(paramiko.Ed25519Key.generate())
            offered.append("ssh-ed25519")
        for name, bits in _ECDSA_BITS.items():
            if name in host_keys:
                keys.append(paramiko.ECDSAKey.generate(bits=bits))
                offered.append(name)
        skipped = [name for name in host_keys if name not in offered]
        if skipped:
            logger.warning(
                f"SSH host_keys have no private key and were dropped: {', '.join(skipped)}"
            )
        if not keys:
            logger.warning("SSH host_keys empty, using rsa-sha2-512 and rsa-sha2-256")
            keys.append(paramiko.RSAKey.generate(2048))
            offered = ["rsa-sha2-512", "rsa-sha2-256"]
        return keys, tuple(offered)

    def _apply_algorithms(self, session: paramiko.Transport):
        opts = session.get_security_options()
        if self.kex:
            opts.kex = self.kex
        if self.ciphers:
            opts.ciphers = self.ciphers
        if self.macs:
            opts.digests = self.macs
        if self.compression:
            opts.compression = self.compression
        opts.key_types = self.host_keys

    def _serve(self, sock, client_ip: str):
        """Run one Paramiko session. Returns 'login', 'nmap', or None."""
        session = None
        try:
            session = paramiko.Transport(sock)
            session.local_version = self.version
            session.banner_timeout = 10
            session.handshake_timeout = 10
            for key in self._server_keys:
                session.add_server_key(key)
            self._apply_algorithms(session)

            auth = _SshAuth(self.auth_banner)
            try:
                session.start_server(server=auth)
            except Exception as e:
                logger.debug(f"SSH handshake with {client_ip} ended before login: {e}")
                return None

            # Client finished key exchange. Strict mode treats that as a probe.
            if self.ban_on_nmap:
                return "nmap"

            deadline = time.time() + 30
            while time.time() < deadline:
                if auth.attempted.wait(0.2):
                    # Let Paramiko send AUTH_FAILED before we drop the socket.
                    time.sleep(0.2)
                    return "login"
                if not session.is_active():
                    return None
            return None
        except Exception as e:
            logger.debug(f"SSH connection lost with {client_ip}: {e}")
            return None
        finally:
            try:
                if session is not None:
                    session.close()
                else:
                    sock.close()
            except Exception:
                pass

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        addr = writer.get_extra_info("peername")
        if not addr:
            try:
                writer.close()
            except Exception:
                pass
            return

        client_ip = addr[0]
        logger.debug(f"New ssh connection: {client_ip}:{addr[1]}")

        sock = writer.get_extra_info("socket")
        try:
            raw = sock.dup()
            raw.setblocking(True)
        except Exception as e:
            logger.debug(f"SSH socket setup failed for {client_ip}: {e}")
            try:
                writer.close()
            except Exception:
                pass
            return

        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

        try:
            reason = await asyncio.to_thread(self._serve, raw, client_ip)
        except Exception as e:
            logger.debug(f"SSH worker failed for {client_ip}: {e}")
            return

        if reason == "login":
            logger.warning(f"⚡ SSH triggered! Login attempt from {client_ip}")
            await self.alert_callback(client_ip)
        elif reason == "nmap":
            logger.warning(f"⚡ Banning Nmap! (kex) from {client_ip}")
            await self.alert_callback(client_ip)

    async def start(self):
        mode_str = "Strict (Ban on Nmap)" if self.ban_on_nmap else "Permissive (Nmap friendly)"
        server = await asyncio.start_server(self.handle_client, self.host, self.port)
        logger.info(f"🎯 SSH Trigger [{mode_str}] started on {self.host}:{self.port}")
        return server
