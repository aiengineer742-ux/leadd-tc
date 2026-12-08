"""Alert fan-out: webhook, Telegram, SMTP. Silent when unconfigured."""
from __future__ import annotations

import asyncio
import json
import logging
import smtplib
from email.mime.text import MIMEText
from typing import Any, Dict
from urllib import request as urllib_request

from .config import Config
from .models import Incident

log = logging.getLogger("leadd.notify")


class Notifier:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    def push(self, inc: Incident) -> None:
        if inc.level in ("INFO", "WATCH"):
            return
        loop = None
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            pass
        payload = inc.as_dict()
        if self.cfg.notify_webhook:
            if loop:
                loop.create_task(self._webhook(payload))
            else:
                asyncio.run(self._webhook(payload))
        if self.cfg.telegram_bot_token and self.cfg.telegram_chat_id:
            if loop:
                loop.create_task(self._telegram(payload))
            else:
                asyncio.run(self._telegram(payload))
        if self.cfg.smtp_host:
            if loop:
                loop.create_task(self._smtp(payload))
            else:
                asyncio.run(self._smtp(payload))

    async def _webhook(self, payload: Dict[str, Any]) -> None:
        body = json.dumps({"event": "INCIDENT", "payload": payload}).encode()
        req = urllib_request.Request(self.cfg.notify_webhook, data=body,
                                     headers={"Content-Type": "application/json"}, method="POST")
        loop = asyncio.get_running_loop()
        try:
            async with asyncio.timeout(5):
                await loop.run_in_executor(None, lambda: urllib_request.urlopen(req, timeout=5))
        except Exception as exc:  # noqa: BLE001
            log.warning("webhook %s failed: %s", self.cfg.notify_webhook, exc)

    async def _telegram(self, payload: Dict[str, Any]) -> None:
        url = (f"https://api.telegram.org/bot{self.cfg.telegram_bot_token}"
               f"/sendMessage")
        text = (f"\u26a0\ufe0f {payload['level']} | {payload['title']}\n"
                f"{payload['detail']}")
        body = json.dumps({"chat_id": self.cfg.telegram_chat_id, "text": text}).encode()
        req = urllib_request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        loop = asyncio.get_running_loop()
        try:
            async with asyncio.timeout(6):
                await loop.run_in_executor(None, lambda: urllib_request.urlopen(req, timeout=6))
        except Exception as exc:  # noqa: BLE001
            log.warning("telegram push failed: %s", exc)

    async def _smtp(self, payload: Dict[str, Any]) -> None:
        msg = MIMEText(
            f"LEVEL: {payload['level']}\nTITLE: {payload['title']}\n"
            f"DETAIL: {payload['detail']}\nZONE: {payload.get('zone','')}\n"
            f"TS: {payload.get('iso','')}"
        )
        msg["Subject"] = f"[LeAAD] {payload['level']} {payload['title']}"
        msg["From"] = self.cfg.smtp_from
        msg["To"] = self.cfg.smtp_to
        loop = asyncio.get_running_loop()

        def _send() -> None:
            with smtplib.SMTP(self.cfg.smtp_host, self.cfg.smtp_port, timeout=8) as s:
                s.starttls()
                s.login(self.cfg.smtp_user, self.cfg.smtp_pass)
                s.send_message(msg)

        try:
            async with asyncio.timeout(10):
                await loop.run_in_executor(None, _send)
        except Exception as exc:  # noqa: BLE001
            log.warning("smtp push failed: %s", exc)