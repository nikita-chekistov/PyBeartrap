import asyncio
import logging
import re

logger = logging.getLogger("BearTrap")

# Telnet command bytes (RFC 854).
IAC = 255
DONT = 254
DO = 253
WONT = 252
WILL = 251
SB = 250
SE = 240

ECHO = 1
SGA = 3
TTYPE = 24
LFLOW = 33
NEW_ENVIRON = 39

# utelnetd option order. nmap's NULL probe hard-matches this plus a login prompt
# as "utelnetd" on Unix, so a version scan looks like a real telnet daemon.
NEGOTIATION = bytes([
    IAC, DO, ECHO,
    IAC, DO, LFLOW,
    IAC, WILL, ECHO,
    IAC, WILL, SGA,
])

_OPTION_CMDS = {WILL, WONT, DO, DONT}
_HOSTNAME_RE = re.compile(r"[A-Za-z0-9_.-]+")


class TelnetTrigger:
    def __init__(self, config: dict, alert_callback):
        self.host = config.get("host", "0.0.0.0")
        self.port = config.get("port", 23)
        self.banner = config.get("banner", "Ubuntu 22.04 LTS")
        self.ban_on_nmap = config.get("ban_on_nmap", False)
        self.alert_callback = alert_callback

        hostname = str(config.get("hostname", "localhost")).strip()
        if not _HOSTNAME_RE.fullmatch(hostname):
            logger.warning(f"Telnet hostname {hostname!r} is not a single token, using 'localhost'")
            hostname = "localhost"
        self.hostname = hostname
        self.greeting, self.prompt = self._build_greeting()

    def _build_greeting(self) -> tuple:
        text = str(self.banner).replace("\r\n", "\n").replace("\r", "\n").strip("\n")
        if text.lower().rstrip().endswith("login:"):
            visible = text.replace("\n", "\r\n")
            if not visible.endswith(" "):
                visible += " "
        else:
            body = text.replace("\n", "\r\n")
            prompt = f"{self.hostname} login: "
            visible = f"{body}\r\n{prompt}" if body else prompt

        prompt = visible.encode("utf-8").split(b"\r\n")[-1]
        if not prompt:
            prompt = f"{self.hostname} login: ".encode("utf-8")
        return NEGOTIATION + visible.encode("utf-8"), prompt

    async def _safe_write(self, writer: asyncio.StreamWriter, data: bytes):
        try:
            writer.write(data)
            await writer.drain()
        except (ConnectionResetError, BrokenPipeError, OSError):
            pass

    def _new_session(self) -> dict:
        return {
            "mode": "user",
            "phase": "data",
            "line": bytearray(),
            "skip_eol": False,
            "opt_cmd": 0,
            "answered": set(),
        }

    def _end_line(self, session: dict, out: bytearray, events: list):
        text = bytes(session["line"])
        session["line"].clear()
        if session["mode"] == "user":
            if text.strip(b" \t"):
                session["mode"] = "password"
                out += b"\r\nPassword: "
                events.append("password")
            else:
                out += b"\r\n" + self.prompt
                events.append("prompt")
            return

        out += b"\r\nLogin incorrect\r\n"
        events.append("fail")

    def _consume(self, data: bytes, session: dict) -> tuple:
        """Parse one chunk. Returns bytes to echo and a list of events.

        Events: prompt, password, fail, nmap.
        """
        out = bytearray()
        events = []

        for byte in data:
            phase = session["phase"]

            if phase == "data":
                if byte == IAC:
                    session["phase"] = "iac"
                    continue
                if byte == 13:
                    session["skip_eol"] = True
                    self._end_line(session, out, events)
                    if "fail" in events:
                        break
                    continue
                if byte in (0, 10) and session["skip_eol"]:
                    session["skip_eol"] = False
                    continue
                session["skip_eol"] = False
                if byte == 10:
                    self._end_line(session, out, events)
                    if "fail" in events:
                        break
                    continue

                if session["mode"] == "password":
                    if byte in (8, 127) and session["line"]:
                        session["line"].pop()
                    elif 32 <= byte <= 126 and len(session["line"]) < 512:
                        session["line"].append(byte)
                    continue

                if byte in (8, 127):
                    if session["line"]:
                        session["line"].pop()
                        out += b"\b \b"
                    continue
                if 32 <= byte <= 126 and len(session["line"]) < 512:
                    session["line"].append(byte)
                    out += bytes([byte])
                continue

            if phase == "iac":
                if byte == IAC:
                    session["phase"] = "data"
                    if len(session["line"]) < 512:
                        session["line"].append(IAC)
                        if session["mode"] == "user":
                            out += bytes([IAC])
                    continue
                if byte == SB:
                    session["phase"] = "sb"
                    events.append("nmap")
                    if self.ban_on_nmap:
                        break
                    continue
                if byte in _OPTION_CMDS:
                    session["opt_cmd"] = byte
                    session["phase"] = "opt"
                    continue
                session["phase"] = "data"
                events.append("nmap")
                if self.ban_on_nmap:
                    break
                continue

            if phase == "opt":
                opt = byte
                cmd = session["opt_cmd"]
                session["phase"] = "data"
                key = (cmd, opt)
                if key not in session["answered"]:
                    session["answered"].add(key)
                    if cmd == WILL and opt == TTYPE:
                        out += bytes([IAC, SB, TTYPE, 1, IAC, SE])
                    elif cmd == WILL and opt == NEW_ENVIRON:
                        out += bytes([IAC, SB, NEW_ENVIRON, 1, IAC, SE])
                events.append("nmap")
                if self.ban_on_nmap:
                    break
                continue

            if phase == "sb":
                if byte == IAC:
                    session["phase"] = "sb_iac"
                continue

            if phase == "sb_iac":
                if byte == SE:
                    session["phase"] = "data"
                elif byte == IAC:
                    session["phase"] = "sb"
                else:
                    session["phase"] = "sb"
                continue

        return bytes(out), events

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        addr = writer.get_extra_info("peername")
        if not addr:
            try:
                writer.close()
            except Exception:
                pass
            return

        client_ip = addr[0]
        logger.debug(f"New telnet connection: {client_ip}:{addr[1]}")
        session = self._new_session()
        attempted = False
        alerted = False

        async def ban(reason: str):
            nonlocal alerted
            if alerted:
                return
            alerted = True
            logger.warning(f"⚡ Telnet triggered! {reason} from {client_ip}")
            await self.alert_callback(client_ip)

        try:
            await self._safe_write(writer, self.greeting)

            while True:
                try:
                    data = await asyncio.wait_for(reader.read(1024), timeout=10.0)
                except asyncio.TimeoutError:
                    if attempted:
                        await self._safe_write(writer, b"\r\nLogin incorrect\r\n")
                        await ban("Login attempt")
                    break
                except (ConnectionResetError, BrokenPipeError, OSError) as e:
                    logger.debug(f"Nmap/client {client_ip} has dropped connection: {e}")
                    break

                if not data:
                    if attempted:
                        await ban("Login attempt")
                    break

                out, events = self._consume(data, session)
                if out:
                    await self._safe_write(writer, out)

                if "password" in events:
                    attempted = True
                if self.ban_on_nmap and "nmap" in events:
                    await ban("Option negotiation")
                    break
                if "fail" in events:
                    await ban("Login attempt")
                    break

        except Exception as e:
            logger.debug(f"Connection lost with {client_ip}: {e}")
        finally:
            try:
                if attempted and not alerted:
                    await ban("Login attempt")
            except Exception as e:
                logger.debug(f"Error banning {client_ip}: {e}")
            try:
                writer.close()
                await writer.wait_closed()
            except (ConnectionResetError, BrokenPipeError, OSError):
                pass
            except Exception as e:
                logger.debug(f"Error closing connection for {client_ip}: {e}")

    async def start(self):
        mode_str = "Strict (Ban on Nmap)" if self.ban_on_nmap else "Permissive (Nmap friendly)"
        server = await asyncio.start_server(self.handle_client, self.host, self.port)
        logger.info(f"🎯 Telnet Trigger [{mode_str}] started on {self.host}:{self.port}")
        return server
