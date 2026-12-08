# PyBearTrap (Python Edition)

[English 🇬🇧](./README.md) | [Русский 🇷🇺](#./README_RU.md)

---

**PyBearTrap (Python Edition)** — это современная, легкая, асинхронная утилита сетевой защиты и ловушка (honeypot), созданная по мотивам оригинального проекта BearTrap на Ruby. Написанная на Python 3.9+ с использованием `asyncio`, она открывает на хосте триггерные порты, эмулирующие легитимные сервисы (FTP, Telnet, SSH). Это позволяет обнаруживать сканеры, перебор паролей (брутфорс) и несанкционированные взаимодействия, автоматически добавляя IP-адреса нарушителей в черный список через `iptables` или системные команды.

Основано на идее: https://github.com/tbennett6421/Beartrap

### Возможности

- **Асинхронная архитектура:** Построена на базе `asyncio` в Python для высокой производительности и низкого потребления ресурсов.
- **Режимы Nmap (Permissive / Strict):** Настраиваемое поведение — безопасный отклик на зонды определения сервисов (`nmap -sV`) или мгновенный бан за агрессивное сканирование.
- **Устойчивая обработка соединений:** Надежное управление сокетами, предотвращающее падение программы при агрессивном сканировании (`nmap -A`).
- **Гибкая политика блокировки:** Поддержка как временных банов с настраиваемым таймаутом, так и бессрочных блокировок (`timeout: 0`).
- **Сохранение правил между перезагрузками:** Автоматическое логирование заблокированных IP и генерация отдельного Bash-скрипта (`banned_rules.sh`) для быстрого восстановления правил.
- **Динамическая подстановка переменных:** Поддержка шаблонов `$IP`, `$DATE` / `$(date)` в системных командах.

### Требования и установка

1. **Системные требования:**
* Операционная система Linux с установленным `iptables`
* Python 3.9 или выше
* Права суперпользователя `root` (для управления правилами фаервола и привязки к привилегированным портам)

2. **Установка:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

```

### Пример конфигурации (`config.yaml`)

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
    action_command: "echo '$DATE: Permanent ban for$IP' >> bans.log"
    rules_file: "banned_rules.sh"

```

### Ручной запуск

Запустите программу с правами администратора:

```bash
sudo python3 beartrap.py -c config.yaml -v

```

**Флаги:**

* `-c`, `--config`: Путь к конфигурационному файлу YAML (Обязательный).
* `-v`, `--verbose`: Включить подробный вывод отладки (debug).

### Запуск в качестве системной службы (`systemd`)

1. Создайте сервисный файл `/etc/systemd/system/beartrap.service`:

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

2. Замените строку:

```ini
ExecStart=/usr/bin/python3 /root/PyBeartrap/beartrap.py -c /root/PyBeartrap/config.yaml

```

Указав путь к интерпретатору Python из вашего виртуального окружения.

3. Включите и запустите службу:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now beartrap

```

4. Просмотр логов:

```bash
sudo journalctl -u beartrap -f

```
