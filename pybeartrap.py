import asyncio
import argparse
import yaml
import logging
from handlers.commandline import CommandlineHandler
from triggers.ftp import FTPTrigger

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("BearTrap")

class BearTrap:
    def __init__(self, config: dict):
        self.config = config
        # Если timeout не указан или равен 0 — бан будет бессрочным
        self.timeout = config.get("timeout", 0)
        self.blocked_addresses = set()
        self.handlers = []
        self.triggers = []

    def load_handlers(self):
        for h_cfg in self.config.get("alert_handlers", []):
            if h_cfg.get("type") == "commandline":
                self.handlers.append(CommandlineHandler(h_cfg))

    def load_triggers(self):
        for t_cfg in self.config.get("triggers", []):
            if t_cfg.get("type") == "ftp":
                self.triggers.append(FTPTrigger(t_cfg, self.got_alert))

    async def got_alert(self, ip: str):
        # Защита от повторной блокировки уже забаненного IP
        if ip in self.blocked_addresses:
            return

        self.blocked_addresses.add(ip)

        # 1. Активируем блокировку через все обработчики
        for h in self.handlers:
            await h.handle_alert(ip)

        # 2. Если timeout > 0, планируем разблокировку. Если 0 — бан вечный!
        if self.timeout > 0:
            logger.info(f"⏳ Разблокировка {ip} запланирована через {self.timeout} сек.")
            asyncio.create_task(self._schedule_unblock(ip))
        else:
            logger.info(f"⛔ IP {ip} заблокирован бессрочно (timeout = 0).")

    async def _schedule_unblock(self, ip: str):
        await asyncio.sleep(self.timeout)
        if ip in self.blocked_addresses:
            self.blocked_addresses.remove(ip)
        
        for h in self.handlers:
            await h.unblock_address(ip)

    async def run(self):
        self.load_handlers()
        self.load_triggers()

        servers = []
        for trigger in self.triggers:
            server = await trigger.start()
            servers.append(server)

        await asyncio.gather(*(server.serve_forever() for server in servers))


def main():
    parser = argparse.ArgumentParser(description="BearTrap v0.3 (Python Edition)")
    parser.add_argument("-c", "--config", required=True, help="Путь к YAML-конфигу")
    parser.add_argument("-v", "--verbose", action="store_true", help="Подробный вывод")
    args = parser.parse_args()

    if args.verbose:
        logger.setLevel(logging.DEBUG)

    with open(args.config, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    app = BearTrap(config)
    
    try:
        asyncio.run(app.run())
    except KeyboardInterrupt:
        logger.info("Работа BearTrap завершена пользователем.")

if __name__ == "__main__":
    main()
