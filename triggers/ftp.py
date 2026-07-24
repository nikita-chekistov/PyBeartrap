import asyncio
import logging

logger = logging.getLogger("BearTrap")

class FTPTrigger:
    def __init__(self, config: dict, alert_callback):
        self.host = config.get("host", "0.0.0.0")
        self.port = config.get("port", 2121)
        self.banner = config.get("banner", "220 (vsFTPd 3.0.3)\r\n")
        self.ban_on_nmap = config.get("ban_on_nmap", False)
        self.alert_callback = alert_callback

    async def _safe_write(self, writer: asyncio.StreamWriter, data: bytes):
        """Безопасная запись данных в сокет."""
        try:
            writer.write(data)
            await writer.drain()
        except (ConnectionResetError, BrokenPipeError, OSError):
            pass

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        addr = writer.get_extra_info('peername')
        if not addr:
            try:
                writer.close()
            except Exception:
                pass
            return
        
        client_ip = addr[0]
        logger.debug(f"Новое подключение: {client_ip}:{addr[1]}")

        try:
            # 1. Отправляем приветственный баннер
            banner_data = self.banner if self.banner.endswith("\r\n") else self.banner + "\r\n"
            await self._safe_write(writer, banner_data.encode('utf-8'))

            while True:
                try:
                    data = await asyncio.wait_for(reader.readline(), timeout=10.0)
                except asyncio.TimeoutError:
                    break
                except (ConnectionResetError, BrokenPipeError, OSError) as e:
                    logger.debug(f"Nmap/клиент {client_ip} сбросил соединение: {e}")
                    break

                if not data:
                    break
                
                raw_command = data.decode('utf-8', errors='ignore').strip()
                if not raw_command:
                    continue

                cmd_parts = raw_command.split(" ", 1)
                cmd = cmd_parts[0].upper()

                logger.debug(f"Получена команда от {client_ip}: {raw_command}")

                # 2. Обработка команд Nmap
                if cmd in ["SYST", "FEAT", "HELP", "NOOP", "PWD", "TYPE"]:
                    if self.ban_on_nmap:
                        logger.warning(f"⚡ Сработало правило Nmap-бана ({cmd}) от {client_ip}")
                        await self.alert_callback(client_ip)
                        break
                    else:
                        if cmd == "SYST":
                            await self._safe_write(writer, b"215 UNIX Type: L8\r\n")
                        elif cmd == "FEAT":
                            await self._safe_write(writer, b"211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n UTF8\r\n211 End\r\n")
                        elif cmd == "HELP":
                            await self._safe_write(writer, b"214-The following commands are recognized.\r\n USER PASS QUIT SYST FEAT PWD\r\n214 Help OK.\r\n")
                        elif cmd == "NOOP":
                            await self._safe_write(writer, b"200 NOOP ok.\r\n")
                        elif cmd in ["PWD", "TYPE"]:
                            await self._safe_write(writer, b"500 Please login with USER and PASS.\r\n")
                        continue

                # 3. Завершение сессии
                elif cmd == "QUIT":
                    await self._safe_write(writer, b"221 Goodbye.\r\n")
                    break

                # 4. Попытка авторизации (USER / PASS)
                elif cmd in ["USER", "PASS"]:
                    logger.warning(f"⚡ Срабатывание триггера! Попытка входа ({cmd}) от {client_ip}")
                    await self._safe_write(writer, b"530 Permission denied.\r\n")
                    await self.alert_callback(client_ip)
                    break

                # Неизвестные команды / мусорные зонды Nmap
                else:
                    if self.ban_on_nmap:
                        logger.warning(f"⚡ Неизвестная команда ({cmd}) от {client_ip} — бан")
                        await self.alert_callback(client_ip)
                        break
                    else:
                        await self._safe_write(writer, b"500 Unknown command.\r\n")

        except Exception as e:
            logger.debug(f"Непредвиденный срыв связи с {client_ip}: {e}")
        finally:
            # Безопасное закрытие сокета без генерации Task exception
            try:
                writer.close()
                await writer.wait_closed()
            except (ConnectionResetError, BrokenPipeError, OSError):
                pass
            except Exception as e:
                logger.debug(f"Ошибка при закрытии сокета для {client_ip}: {e}")

    async def start(self):
        mode_str = "Strict (Ban on Nmap)" if self.ban_on_nmap else "Permissive (Nmap friendly)"
        server = await asyncio.start_server(self.handle_client, self.host, self.port)
        logger.info(f"🎯 FTP Trigger [{mode_str}] запущен на {self.host}:{self.port}")
        return server
