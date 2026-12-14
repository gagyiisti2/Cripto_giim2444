"""Strukturalt naplozas kepernyore es /log-ra (7.1).

Soronkent: idobelyeg, szereplo azonositoja, session_id, esemeny.
"""
from __future__ import annotations

from datetime import datetime, timezone


class LogBook:
    def __init__(self, actor: str):
        self.actor = actor
        self._lines: list[str] = []

    def event(self, session_id: str | None, text: str) -> None:
        ts = datetime.now(timezone.utc).isoformat()
        line = f"{ts}\t{self.actor}\t{session_id or '-'}\t{text}"
        self._lines.append(line)
        print(line, flush=True)

    def text(self) -> str:
        return "\n".join(self._lines)
