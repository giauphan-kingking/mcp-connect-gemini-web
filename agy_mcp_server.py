#!/usr/bin/env python3
"""Lightweight HTTPS-ready MCP Server (Streamable HTTP) wrapping `agy -p` for Gemini Web.

Designed for Ubuntu Linux (`server-vps-compute`) with ZERO external pip dependencies
(pure Python 3.10+ standard library). Implements MCP Streamable HTTP (2025-03-26 through
2025-11-25) compatible with Google Gemini Connected Apps & Gemini Apps Developer Mode.

Quick Start on `server-vps-compute`:
------------------------------------
1. Save and run once to generate the secret key (`~/.config/agy-mcp-bridge/secret.key`):
     mkdir -p ~/agy-mcp && cp agy_mcp_server.py ~/agy-mcp/
     chmod +x ~/agy-mcp/agy_mcp_server.py
     AGY_ALLOWED_ROOT=/home/ubuntu python3 ~/agy-mcp/agy_mcp_server.py

2. Expose `127.0.0.1:8788` over HTTPS (Cloudflare Tunnel or Nginx/Caddy reverse proxy):
     # Quick temporary tunnel test:
     cloudflared tunnel --url http://127.0.0.1:8788
     # Note: In Nginx/Cloudflare, keep proxy read timeout >= 300s for long `agy -p` runs.

3. Register as a systemd user service (`~/.config/systemd/user/agy-mcp-bridge.service`):
     [Unit]
     Description=Antigravity CLI MCP Bridge for Gemini Web
     After=network.target

     [Service]
     Type=simple
     Environment=AGY_ALLOWED_ROOT=/home/ubuntu
     Environment=AGY_DEFAULT_WORKDIR=/home/ubuntu/gateway-modules
     Environment=AGY_MCP_PORT=8788
     ExecStart=/usr/bin/python3 /home/ubuntu/agy-mcp/agy_mcp_server.py
     Restart=always
     RestartSec=3

     [Install]
     WantedBy=default.target

   Enable it:
     systemctl --user daemon-reload
     systemctl --user enable --now agy-mcp-bridge.service

4. Connect to Gemini Web (`gemini.google.com`):
   - Ensure personal Google Account language is `English (United States)`, Activity is ON,
     and you access from a US IP.
   - Open `https://gemini.google.com/devmode` (or `Settings -> Connected Apps -> Add a custom app`).
   - Paste: `https://<your-https-domain>/mcp/<SECRET_KEY_FROM_STARTUP_LOG>`
   - Save the app (e.g. `AgyVPS`), then in Gemini Web (Task/Chat) or Gemini Mobile App,
     type `@AgyVPS` to inspect or run tasks on `server-vps-compute`.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("agy-mcp-bridge")

SUPPORTED_PROTOCOL_VERSIONS = (
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
)
DEFAULT_PROTOCOL_VERSION = "2025-06-18"

HOST = os.environ.get("AGY_MCP_HOST", "127.0.0.1")
PORT = int(os.environ.get("AGY_MCP_PORT", "8788"))
AGY_BIN = os.environ.get("AGY_BIN") or shutil.which("agy") or str(Path.home() / ".local/bin/agy")
ALLOWED_ROOT = Path(os.environ.get("AGY_ALLOWED_ROOT", str(Path.home()))).resolve()
DEFAULT_WORKDIR = Path(
    os.environ.get("AGY_DEFAULT_WORKDIR", str(ALLOWED_ROOT / "gateway-modules"))
).resolve()
if not DEFAULT_WORKDIR.exists() or not DEFAULT_WORKDIR.is_relative_to(ALLOWED_ROOT):
    DEFAULT_WORKDIR = ALLOWED_ROOT

MAX_OUTPUT_CHARS = int(os.environ.get("AGY_MAX_OUTPUT_CHARS", "24000"))
DEFAULT_TIMEOUT_SEC = int(os.environ.get("AGY_TIMEOUT_SEC", "240"))
MAX_TIMEOUT_SEC = int(os.environ.get("AGY_MAX_TIMEOUT_SEC", "600"))
ALLOW_SKIP_PERMISSIONS = os.environ.get("AGY_ALLOW_SKIP_PERMISSIONS", "0") == "1"

SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")
VALID_EFFORTS = {"low", "medium", "high", "xhigh", "max"}


def load_or_create_secret() -> str:
    """Loads `AGY_MCP_SECRET` from env or persists a 43-char key with 0600 permissions."""
    env_secret = os.environ.get("AGY_MCP_SECRET", "").strip()
    if env_secret:
        return env_secret

    key_path = Path(
        os.environ.get(
            "AGY_MCP_KEY_FILE",
            str(Path.home() / ".config" / "agy-mcp-bridge" / "secret.key"),
        )
    )
    if key_path.exists():
        existing = key_path.read_text(encoding="utf-8").strip()
        if existing:
            return existing

    key_path.parent.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_urlsafe(32)
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(generated + "\n")
    return generated


MCP_SECRET = load_or_create_secret()

SERVER_INSTRUCTIONS = (
    "Controls Antigravity CLI (agy) workspaces on server-vps-compute. "
    "Use agy_server_status to check server health and git state, agy_ask_readonly "
    "for read-only code inspection or planning, and agy_run_task when editing files "
    "or executing commands in an allowed workspace."
)

TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "agy_server_status",
        "description": (
            "Checks Antigravity CLI version, remote-control daemon state, available "
            "project folders under the allowed root, and git status of a target workspace."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workdir": {
                    "type": "string",
                    "description": (
                        "Optional workspace directory name or path inside the allowed root "
                        "(for example 'gateway-modules')."
                    ),
                }
            },
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Check VPS & Antigravity Status",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "agy_ask_readonly",
        "description": (
            "Runs Antigravity CLI (agy -p) in read-only 'plan' mode to analyze code, "
            "review diffs, debug logs, or design implementation plans without modifying files."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {
                    "type": "string",
                    "description": "Question or analysis instruction for agy.",
                },
                "workdir": {
                    "type": "string",
                    "description": "Optional workspace path relative to allowed root.",
                },
                "conversation_id": {
                    "type": "string",
                    "description": "Optional conversation_id from an earlier turn to resume context.",
                },
                "model": {
                    "type": "string",
                    "description": "Optional agy model slug (e.g. 'gemini-4-neon-high').",
                },
                "effort": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "xhigh", "max"],
                    "description": "Optional reasoning effort level.",
                },
                "timeout_sec": {
                    "type": "integer",
                    "minimum": 15,
                    "maximum": MAX_TIMEOUT_SEC,
                    "description": f"Timeout in seconds (default {DEFAULT_TIMEOUT_SEC}).",
                },
            },
            "required": ["prompt"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Ask Antigravity (Read-Only Plan Mode)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "agy_run_task",
        "description": (
            "Executes an agentic coding or shell task via `agy -p` inside a workspace on "
            "server-vps-compute. Returns the agent response and `conversation_id` for follow-ups."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {
                    "type": "string",
                    "description": "Actionable task instruction for Antigravity CLI.",
                },
                "workdir": {
                    "type": "string",
                    "description": "Optional workspace path relative to allowed root.",
                },
                "conversation_id": {
                    "type": "string",
                    "description": "Optional conversation_id from a prior agy tool call to continue.",
                },
                "model": {
                    "type": "string",
                    "description": "Optional agy model slug.",
                },
                "effort": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "xhigh", "max"],
                    "description": "Optional reasoning effort level.",
                },
                "auto_approve": {
                    "type": "boolean",
                    "description": (
                        "If true and AGY_ALLOW_SKIP_PERMISSIONS=1 is enabled on the server, "
                        "passes --dangerously-skip-permissions. Otherwise uses settings.json policy."
                    ),
                },
                "timeout_sec": {
                    "type": "integer",
                    "minimum": 15,
                    "maximum": MAX_TIMEOUT_SEC,
                    "description": f"Timeout in seconds (default {DEFAULT_TIMEOUT_SEC}).",
                },
            },
            "required": ["prompt"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Run Antigravity Task on VPS",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    },
]


def truncate_text(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    half = (limit - 120) // 2
    return (
        f"{text[:half]}\n\n"
        f"... [truncated {len(text) - limit} chars to fit Connected Apps limit] ...\n\n"
        f"{text[-half:]}"
    )


def resolve_workdir(raw_workdir: str | None) -> Path:
    if not raw_workdir or not raw_workdir.strip():
        target = DEFAULT_WORKDIR
    else:
        candidate = Path(raw_workdir.strip())
        target = (
            candidate.resolve()
            if candidate.is_absolute()
            else (ALLOWED_ROOT / candidate).resolve()
        )

    if not target.is_relative_to(ALLOWED_ROOT):
        raise ValueError(f"workdir '{raw_workdir}' is outside ALLOWED_ROOT ({ALLOWED_ROOT})")
    if not target.is_dir():
        raise ValueError(f"workdir '{target}' does not exist or is not a directory")
    return target


def run_short_cmd(cmd: list[str], cwd: Path, timeout: int = 10) -> str:
    try:
        completed = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        out = (completed.stdout or "").strip()
        err = (completed.stderr or "").strip()
        return out if out else (err or f"(exit {completed.returncode})")
    except FileNotFoundError:
        return f"(binary not found: {cmd[0]})"
    except subprocess.TimeoutExpired:
        return f"(timed out after {timeout}s)"


def execute_agy_headless(args: dict[str, Any], readonly_plan: bool) -> dict[str, Any]:
    prompt = str(args.get("prompt", "")).strip()
    if not prompt:
        raise ValueError("'prompt' must be a non-empty string")

    workdir = resolve_workdir(args.get("workdir"))
    timeout_sec = int(args.get("timeout_sec") or DEFAULT_TIMEOUT_SEC)
    timeout_sec = max(15, min(timeout_sec, MAX_TIMEOUT_SEC))

    cmd: list[str] = [
        AGY_BIN,
        "-p",
        prompt,
        "--output-format",
        "json",
        "--print-timeout",
        f"{timeout_sec}s",
    ]

    if readonly_plan:
        cmd.extend(["--mode", "plan"])

    conversation_id = args.get("conversation_id")
    if conversation_id:
        conv = str(conversation_id).strip()
        if not SAFE_SLUG_RE.match(conv):
            raise ValueError("Invalid conversation_id format")
        cmd.extend(["--conversation", conv])

    model = args.get("model")
    if model:
        model_slug = str(model).strip()
        if not SAFE_SLUG_RE.match(model_slug):
            raise ValueError("Invalid model slug format")
        cmd.extend(["--model", model_slug])

    effort = args.get("effort")
    if effort:
        effort_val = str(effort).strip().lower()
        if effort_val not in VALID_EFFORTS:
            raise ValueError(f"Invalid effort '{effort_val}'")
        cmd.extend(["--effort", effort_val])

    if not readonly_plan and args.get("auto_approve") is True and ALLOW_SKIP_PERMISSIONS:
        cmd.append("--dangerously-skip-permissions")

    env = os.environ.copy()
    env.setdefault("TERM", "dumb")

    try:
        completed = subprocess.run(
            cmd,
            cwd=str(workdir),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec + 15,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"Cannot find agy binary at '{AGY_BIN}'. Set AGY_BIN env var to full path."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        return {
            "isError": True,
            "content": [
                {
                    "type": "text",
                    "text": f"agy timed out after {timeout_sec}s in {workdir}.",
                }
            ],
        }

    stdout = (completed.stdout or "").strip()
    stderr = (completed.stderr or "").strip()

    parsed: dict[str, Any] | None = None
    if stdout:
        for line in reversed(stdout.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    parsed = json.loads(line)
                    break
                except json.JSONDecodeError:
                    continue

    if parsed is not None:
        status = parsed.get("status", "UNKNOWN")
        conv_id = parsed.get("conversation_id", "")
        duration = parsed.get("duration_seconds")
        response_body = parsed.get("response") or parsed.get("error") or ""
        header_parts = [
            f"workdir: {workdir}",
            f"status: {status}",
        ]
        if conv_id:
            header_parts.append(f"conversation_id: {conv_id}")
        if duration is not None:
            header_parts.append(f"duration_s: {duration}")

        formatted = f"[{' | '.join(header_parts)}]\n\n{truncate_text(str(response_body).strip())}"
        if stderr and status != "SUCCESS":
            formatted += f"\n\n[stderr]\n{truncate_text(stderr, 3000)}"
        return {
            "isError": status != "SUCCESS" or completed.returncode != 0,
            "content": [{"type": "text", "text": formatted}],
        }

    combined = "\n\n".join(part for part in (stdout, stderr) if part)
    return {
        "isError": completed.returncode != 0,
        "content": [
            {
                "type": "text",
                "text": (
                    f"[workdir: {workdir} | exit_code: {completed.returncode}]\n\n"
                    f"{truncate_text(combined or '(empty output)')}"
                ),
            }
        ],
    }


def handle_tool_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "agy_server_status":
        workdir = resolve_workdir(arguments.get("workdir"))
        projects = sorted(
            p.name
            for p in ALLOWED_ROOT.iterdir()
            if p.is_dir() and not p.name.startswith(".")
        )[:30]
        agy_ver = run_short_cmd([AGY_BIN, "--version"], cwd=workdir)
        rc_status = run_short_cmd([AGY_BIN, "remote-control", "status"], cwd=workdir)
        git_status = (
            run_short_cmd(["git", "status", "-sb"], cwd=workdir)
            if (workdir / ".git").exists()
            else "(not a git repository)"
        )
        report = (
            f"Host allowed root: {ALLOWED_ROOT}\n"
            f"Active workdir: {workdir}\n"
            f"agy binary ({AGY_BIN}): {agy_ver}\n"
            f"remote-control daemon: {rc_status}\n"
            f"Top directories: {', '.join(projects) or '(none)'}\n"
            f"Git status ({workdir.name}):\n{git_status}"
        )
        return {"isError": False, "content": [{"type": "text", "text": report}]}

    if name == "agy_ask_readonly":
        return execute_agy_headless(arguments, readonly_plan=True)

    if name == "agy_run_task":
        return execute_agy_headless(arguments, readonly_plan=False)

    raise KeyError(f"Unknown tool: {name}")


def dispatch_jsonrpc(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Processes a single JSON-RPC 2.0 message; returns None for notifications."""
    msg_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if "id" not in msg:
        # Notifications (e.g., notifications/initialized, notifications/cancelled)
        return None

    if method == "initialize":
        client_ver = str(params.get("protocolVersion", ""))
        negotiated = (
            client_ver
            if client_ver in SUPPORTED_PROTOCOL_VERSIONS
            else DEFAULT_PROTOCOL_VERSION
        )
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "agy-vps-bridge", "version": "1.0.0"},
                "instructions": SERVER_INSTRUCTIONS,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS_SCHEMA}}

    if method == "tools/call":
        tool_name = params.get("name")
        tool_args = params.get("arguments") or {}
        if not isinstance(tool_name, str) or not isinstance(tool_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid tools/call parameters"},
            }
        try:
            result = handle_tool_call(tool_name, tool_args)
            return {"jsonrpc": "2.0", "id": msg_id, "result": result}
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": str(exc)},
            }
        except ValueError as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": str(exc)},
            }
        except Exception as exc:  # noqa: BLE001
            logger.exception("Unhandled error during tools/call (%s)", tool_name)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": f"Execution error: {exc}"}],
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


class MCPStreamableHTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        # Redact secret token from logs
        redacted_path = re.sub(r"/mcp/[^/?\s]+", "/mcp/[REDACTED]", self.path)
        logger.info("%s - %s (%s)", self.address_string(), fmt % args, redacted_path)

    def _is_authorized(self) -> bool:
        parsed = urlparse(self.path)
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) == 2 and parts[0] == "mcp":
            if hmac.compare_digest(parts[1], MCP_SECRET):
                return True
        if len(parts) == 1 and parts[0] == "mcp":
            auth_header = self.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                token = auth_header[len("Bearer ") :].strip()
                if hmac.compare_digest(token, MCP_SECRET):
                    return True
        return False

    def _send_json(self, status: int, payload: Any | None = None, extra_headers: dict[str, str] | None = None) -> None:
        body = b"" if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        if payload is not None:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for key, val in extra_headers.items():
                self.send_header(key, val)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send_json(
            HTTPStatus.NO_CONTENT,
            None,
            {
                "Allow": "POST, OPTIONS, DELETE",
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": "POST, OPTIONS, DELETE",
                "Access-Control-Allow-Headers": "Content-Type, Accept, Authorization, Mcp-Session-Id",
            },
        )

    def do_GET(self) -> None:  # noqa: N802
        if urlparse(self.path).path == "/healthz":
            self._send_json(HTTPStatus.OK, {"ok": True, "service": "agy-vps-bridge"})
            return
        if not self._is_authorized():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
        # Stateless Streamable HTTP explicitly returns 405 on optional GET SSE stream
        self._send_json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {"error": "Stateless Streamable HTTP server; send JSON-RPC requests via POST."},
            {"Allow": "POST, OPTIONS, DELETE"},
        )

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._is_authorized():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
        self._send_json(HTTPStatus.NO_CONTENT, None)

    def do_POST(self) -> None:  # noqa: N802
        if not self._is_authorized():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        content_len = int(self.headers.get("Content-Length", "0"))
        if content_len <= 0 or content_len > 2 * 1024 * 1024:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Content-Length"},
                },
            )
            return

        raw_body = self.rfile.read(content_len)
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                },
            )
            return

        if isinstance(payload, list):
            if not payload:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "Empty batch"},
                    },
                )
                return
            responses = [
                resp for item in payload if isinstance(item, dict) and (resp := dispatch_jsonrpc(item)) is not None
            ]
            if not responses:
                self._send_json(HTTPStatus.ACCEPTED, None)
            else:
                self._send_json(HTTPStatus.OK, responses)
            return

        if not isinstance(payload, dict):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request"},
                },
            )
            return

        response = dispatch_jsonrpc(payload)
        if response is None:
            self._send_json(HTTPStatus.ACCEPTED, None)
        else:
            self._send_json(HTTPStatus.OK, response)


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), MCPStreamableHTTPHandler)
    logger.info("Starting agy-vps-bridge on http://%s:%d", HOST, PORT)
    logger.info("Allowed workspace root : %s", ALLOWED_ROOT)
    logger.info("Default workdir        : %s", DEFAULT_WORKDIR)
    logger.info("agy binary path        : %s", AGY_BIN)
    logger.info("MCP Endpoint path      : /mcp/%s", MCP_SECRET)
    logger.info("Paste into Gemini Web  : https://<YOUR-HTTPS-DOMAIN>/mcp/%s", MCP_SECRET)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    sys.exit(main())
