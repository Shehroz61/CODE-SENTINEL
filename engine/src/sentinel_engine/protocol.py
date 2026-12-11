"""JSON-RPC 2.0 validation, error objects and frame serialisation.

Error codes are part of the contract (``docs/02-architecture.md``).  They are
stable: a code is never reused for a different meaning, and no new code is added
without a documented decision.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Optional

__all__ = [
    "JSONRPC_VERSION",
    "PARSE_ERROR",
    "INVALID_REQUEST",
    "METHOD_NOT_FOUND",
    "INVALID_PARAMS",
    "INTERNAL_ERROR",
    "FRAME_TOO_LARGE",
    "FRAME_MALFORMED",
    "SCAN_OUTSIDE_WORKSPACE",
    "SCAN_NOT_A_FILE",
    "SCAN_NOT_PYTHON",
    "SCAN_TOO_LARGE",
    "SCANNER_UNAVAILABLE",
    "SCAN_BUSY",
    "Request",
    "RequestError",
    "parse_request",
    "encode_frame",
    "ok_response",
    "error_response",
]

JSONRPC_VERSION = "2.0"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

FRAME_TOO_LARGE = -32001
FRAME_MALFORMED = -32002

SCAN_OUTSIDE_WORKSPACE = -32010
SCAN_NOT_A_FILE = -32011
SCAN_NOT_PYTHON = -32012
SCAN_TOO_LARGE = -32013
SCANNER_UNAVAILABLE = -32014
SCAN_BUSY = -32015


class RequestError(Exception):
    """A recoverable fault that is answered with a JSON-RPC error."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


@dataclass(frozen=True)
class Request:
    id: int
    method: str
    params: dict


def error_response(
    request_id: Optional[int], code: int, message: str, data: Any = None
) -> dict:
    error: dict = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "error": error}


def ok_response(request_id: int, result: Any) -> dict:
    return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "result": result}


def encode_frame(payload: dict) -> bytes:
    """Serialise one frame.  Deterministic: no whitespace, byte length.

    ``ensure_ascii=True`` is deliberate: it keeps every frame body ASCII, so the
    declared ``Content-Length`` equals the body's character count as well as its
    byte count.  The extension decodes frames as UTF-8 strings and relies on that
    equality; escaping non-ASCII text as ``\\uXXXX`` keeps the two in step.
    """
    body = json.dumps(
        payload, ensure_ascii=True, separators=(",", ":")
    ).encode("ascii")
    return b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body


def parse_request(body: bytes) -> Request:
    """Validate framing-agnostic request shape (recoverable classes R1-R7)."""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RequestError(PARSE_ERROR, "frame body is not valid UTF-8") from exc

    if not text.strip():
        raise RequestError(PARSE_ERROR, "empty frame body")

    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise RequestError(PARSE_ERROR, "frame body is not valid JSON") from exc

    if not isinstance(payload, dict):
        raise RequestError(INVALID_REQUEST, "request must be a JSON object")
    if payload.get("jsonrpc") != JSONRPC_VERSION:
        raise RequestError(INVALID_REQUEST, 'jsonrpc must be "2.0"')

    method = payload.get("method")
    if not isinstance(method, str) or not method:
        raise RequestError(INVALID_REQUEST, "method must be a non-empty string")

    request_id = payload.get("id")
    if isinstance(request_id, bool) or not isinstance(request_id, int):
        raise RequestError(INVALID_REQUEST, "id must be an integer")

    params = payload.get("params", {})
    if not isinstance(params, dict):
        raise RequestError(INVALID_REQUEST, "params must be a JSON object")

    return Request(id=request_id, method=method, params=params)
