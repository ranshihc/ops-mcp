"""An expected refusal or failure; becomes a result with this status and reason code, never a stack trace."""

from __future__ import annotations


class ToolError(Exception):
    def __init__(self, status: str, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
