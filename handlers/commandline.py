import asyncio
import re
import os
import logging
from datetime import datetime

logger = logging.getLogger("BearTrap")

class CommandlineHandler:
    def __init__(self, config: dict):
        self.block_cmd = config.get("block_command")
        self.unblock_cmd = config.get("unblock_command")
        self.action_cmd = config.get("action_command")
        self.rules_file = config.get("rules_file", "banned_rules.sh")
        self.ip_regex = re.compile(r"[^\.0-9a-fA-F:]")

    def sanitize_ip(self, ip: str) -> str:
        return self.ip_regex.sub("", ip)

    async def _run_command(self, template: str, ip: str):
        if not template:
            return
        
        sanitized_ip = self.sanitize_ip(ip)
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # Подставляем и $IP, и $DATE / $(date)
        cmd = template.replace("$IP", sanitized_ip)
        cmd = cmd.replace("$DATE", now_str)
        cmd = cmd.replace("$(date)", now_str)
        
        try:
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL
            )
            await proc.communicate()
            logger.debug(f"Выполнена команда: {cmd}")
        except Exception as e:
            logger.error(f"Ошибка при выполнении команды '{cmd}': {e}")
    async def _run_command(self, template: str, ip: str):
        if not template:
            return
        sanitized_ip = self.sanitize_ip(ip)
        cmd = template.replace("$IP", sanitized_ip)
        
        try:
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL
            )
            await proc.communicate()
            logger.debug(f"Выполнена команда: {cmd}")
        except Exception as e:
            logger.error(f"Ошибка при выполнении команды '{cmd}': {e}")

    async def handle_alert(self, ip: str):
        logger.warning(f"🚨 БЛОКИРОВКА IP: {ip}")
        # 1. Применяем блокировку в системе
        await self._run_command(self.block_cmd, ip)
        # 2. Выполняем пользовательскую команду (логирование)
        await self._run_command(self.action_cmd, ip)
        # 3. Сохраняем команду блокировки в постоянный файл правила
        await self._append_to_rules_file(ip)

    async def unblock_address(self, ip: str):
        logger.info(f"🔓 РАЗБЛОКИРОВКА IP: {ip}")
        await self._run_command(self.unblock_cmd, ip)

    async def _append_to_rules_file(self, ip: str):
        """Сохраняет готовую команду iptables в отдельный файл скрипта."""
        sanitized_ip = self.sanitize_ip(ip)
        rule = f"iptables -A INPUT -s {sanitized_ip} -j DROP\n"
        
        # Если файл еще не существует, создаем его с shebang и делаем исполняемым
        file_exists = os.path.exists(self.rules_file)
        
        try:
            with open(self.rules_file, "a", encoding="utf-8") as f:
                if not file_exists:
                    f.write("#!/bin/bash\n")
                    f.write("# Автоматически сгенерированный список правил BearTrap\n\n")
                f.write(rule)
            
            if not file_exists:
                os.chmod(self.rules_file, 0o755)  # Делаем файл исполняемым (chmod +x)
                
            logger.debug(f"Правило для {sanitized_ip} сохранено в {self.rules_file}")
        except Exception as e:
            logger.error(f"Ошибка при записи в {self.rules_file}: {e}")
