import asyncio
import argparse
import yaml
import logging
from handlers.commandline import CommandlineHandler
from triggers.ftp import FTPTrigger
from triggers.telnet import TelnetTrigger
from triggers.ssh import SSHTrigger

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("BearTrap")

class BearTrap:
    def __init__(self, config: dict):
        self.config = config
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
            elif t_cfg.get("type") == "telnet":
                self.triggers.append(TelnetTrigger(t_cfg, self.got_alert))
            elif t_cfg.get("type") == "ssh":
                self.triggers.append(SSHTrigger(t_cfg, self.got_alert))

    async def got_alert(self, ip: str):
        # Dont ban multiple times in case of series of requests
        if ip in self.blocked_addresses:
            return

        self.blocked_addresses.add(ip)

        # Lets ban this fella
        for h in self.handlers:
            await h.handle_alert(ip)

        # See timeout in config.yaml
        if self.timeout > 0:
            logger.info(f"⏳ Unbanning {ip} in {self.timeout} seconds.")
            asyncio.create_task(self._schedule_unblock(ip))
        else:
            logger.info(f"⛔ IP {ip} permanently banned.")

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
    parser = argparse.ArgumentParser(description="PyBearTrap v0.3")
    parser.add_argument("-c", "--config", required=True, help="Path to the config file")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    args = parser.parse_args()

    if args.verbose:
        logger.setLevel(logging.DEBUG)

    with open(args.config, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    app = BearTrap(config)
    
    try:
        asyncio.run(app.run())
    except KeyboardInterrupt:
        logger.info("Goo dby e wor ld.")

if __name__ == "__main__":
    main()
