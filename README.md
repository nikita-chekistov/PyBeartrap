
# PyBearTrap (Python Edition)

[English 🇬🇧](./README.md) | [Русский 🇷🇺](./README_RU.md)

---

**PyBearTrap (Python Edition)** is a modern, lightweight, asynchronous network defense utility and honeypot inspired by the original Ruby-based BearTrap. Written in Python 3.9+ using `asyncio`, it opens trigger ports on the host that emulate legitimate services (FTP, Telnet, SSH) to detect scanners, brute-force attacks, and unauthorized interactions, automatically blacklisting offending IP addresses via `iptables` or system commands.

Inspired by: https://github.com/tbennett6421/Beartrap

### Features

- **Asynchronous Architecture:** Built on Python's `asyncio` for high performance and low resource usage.
- **Nmap Friendly / Strict Modes:** Configurable behavior to either interact safely with scanner identification probes (`nmap -sV`) or ban aggressive scanning instantly.
- **Resilient Connection Handling:** Robust socket management preventing crashes during aggressive network probes (`nmap -A`).
- **Flexible Banning Policy:** Supports temporary bans with customizable timeouts as well as permanent bans (`timeout: 0`).
- **Persistent Rule Generation:** Automatically logs banned IPs and generates a standalone Bash script (`banned_rules.sh`) to restore rules across reboots.
- **Dynamic Variable Substitution:** Supports `$IP`, `$DATE` / `$(date)` placeholders in system shell commands.

### Installation & Prerequisites

1. **Requirements:**
* Linux OS with `iptables`
* Python 3.9 or higher
* Root privileges (to manipulate firewall rules and bind to low ports)


2. **Install:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```



### Configuration example (`config.yaml`)

```yaml
timeout: 0 

triggers:
  - type: ftp
    host: "0.0.0.0"
    port: 2121
    banner: "220 (vsFTPd 3.0.3)\r\n"
    ban_on_nmap: false
  - type: telnet
    host: "0.0.0.0"
    port: 2323
    banner: "Ubuntu 22.04 LTS"
    hostname: "localhost"
    ban_on_nmap: false
  - type: ssh
    host: "0.0.0.0"
    port: 2222
    banner: "SSH-2.0-OpenSSH_8.9p1"
    auth_banner: "Ubuntu 22.04 LTS"
    ban_on_nmap: false
    kex:
      - curve25519-sha256@libssh.org
      - diffie-hellman-group14-sha256
    ciphers:
      - aes128-ctr
      - aes256-ctr
    macs:
      - hmac-sha2-256
    host_keys:
      - rsa-sha2-512
      - rsa-sha2-256

alert_handlers:
  - type: commandline
    block_command: "iptables -A INPUT -s $IP -j DROP"
    unblock_command: "iptables -D INPUT -s $IP -j DROP"
    action_command: "echo '$DATE: Permanent ban for $IP' >> bans.log"
    rules_file: "banned_rules.sh"

```

### Manual Usage

Run the program with administrative privileges:

```bash
sudo python3 beartrap.py -c config.yaml -v

```

**Flags:**

* `-c`, `--config`: Path to the YAML configuration file (Required).
* `-v`, `--verbose`: Enable debug output.

### Running as a System Service (`systemd`)

1. Create a service file `/etc/systemd/system/beartrap.service`:
```ini
[Unit]
Description=BearTrap Network Defense Utility
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/root/PyBeartrap
ExecStart=/usr/bin/python3 /root/PyBeartrap/beartrap.py -c /root/PyBeartrap/config.yaml
Restart=always
RestartSec=5s
StandardOutput=journal
StandardError=journal
SyslogIdentifier=beartrap

[Install]
WantedBy=multi-user.target

```

2. Replace 
```ini
ExecStart=/usr/bin/python3 /root/PyBeartrap/beartrap.py -c /root/PyBeartrap/config.yaml
```

With your path to virtual environment

3. Enable and start the service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now beartrap

```


3. Check logs:
```bash
sudo journalctl -u beartrap -f

```




