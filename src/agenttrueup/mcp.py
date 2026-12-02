"""Minimal MCP (Model Context Protocol) stdio server for agenttrueup.

Lets the *current* AI coding agent audit itself or past sessions through the
standard MCP tool protocol, with zero third-party dependencies (JSON-RPC 2.0
over stdio lines).  All scan results are redacted exactly like the CLI.

Usage:  trueup mcp        (or: python -m agenttrueup mcp)
"""

from __future__ import annotations

import json
import sys

from . import __version__
from .models import sev_at_least
from .redact import redact_data
from .scan import scan as run_scan

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "trueup_scan",
        "description": (
            "Audit local AI coding agent sessions: verify agent claims "
            "(deleted/created/edited/installed) against the filesystem, list "
            "secret exposures (redacted), dangerous commands, exfiltration "
            "signals and leftover residue. Read-only, offline."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array", "items": {"type": "string"},
                    "description": "Extra transcript files/dirs to audit.",
                },
                "only_paths": {
                    "type": "boolean",
                    "description": "Audit ONLY the given paths, skip auto-detected stores.",
                },
                "agents": {
                    "type": "array", "items": {"type": "string"},
                    "description": "Agent filter: claude, codex, zcode, gemini, goose, opencode, qwen.",
                },
                "since": {
                    "type": "string",
                    "description": "Only sessions updated after this: 7d, 24h, 2w, or ISO date.",
                },
                "fail_on": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info", "never"],
                    "description": "Severity floor that sets isError=true on the result.",
                },
            },
        },
    },
    {
        "name": "trueup_doctor",
        "description": "Show which agent session stores exist on this machine.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _tool_scan(args: dict) -> tuple[str, bool]:
    for key in ("paths", "agents"):
        value = args.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError(f"{key} must be an array of strings")
    if "only_paths" in args and not isinstance(args["only_paths"], bool):
        raise ValueError("only_paths must be a boolean")
    if "since" in args and not isinstance(args["since"], str):
        raise ValueError("since must be a string")
    if args.get("fail_on", "never") not in ("critical", "high", "medium", "low", "info", "never"):
        raise ValueError("fail_on must be a supported severity or never")
    res = run_scan(
        paths=args.get("paths", []),
        agents=args.get("agents", []),
        since=args.get("since", ""),
        reveal=False,
        verbose=False,
        only_paths=args.get("only_paths", False),
    )
    doc = {
        "summary": {
            "sessions": res.stats.get("sessions", 0),
            "events": res.stats.get("events", 0),
            "findings": res.stats.get("findings", 0),
            "findings_by_severity": res.stats.get("findings_by_severity", {}),
            "claims": res.stats.get("claims", 0),
            "claims_failed": res.stats.get("claims_failed", 0),
            "warnings": res.stats.get("warnings", []),
        },
        "findings": [f.to_dict() for f in res.findings],
        "claims": [c.to_dict() for c in res.claims
                   if c.status != "ok"][:200],
        "stats": res.stats,
    }
    fail_on = str(args.get("fail_on") or "never").lower()
    bad = fail_on != "never" and any(
        sev_at_least(f.severity, fail_on) for f in res.findings)
    return json.dumps(redact_data(doc), ensure_ascii=False, indent=2), bool(bad)


def _tool_doctor(_args: dict) -> tuple[str, bool]:
    from .stores import candidate_stores
    doc = {"version": __version__,
           "stores": [s.to_dict() for s in candidate_stores()]}
    return json.dumps(redact_data(doc), ensure_ascii=False, indent=2), False


def _error(rid, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def _dispatch(req) -> dict | None:
    if (not isinstance(req, dict) or req.get("jsonrpc") != "2.0"
            or not isinstance(req.get("method"), str)):
        return _error(None, -32600, "invalid request")
    method = req.get("method")
    rid = req.get("id")
    is_notification = "id" not in req
    try:
        params = req.get("params", {})
        if not isinstance(params, dict):
            raise ValueError("params must be an object")
        if method == "initialize":
            result = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "agenttrueup", "version": __version__},
            }
        elif method == "notifications/initialized" or method.startswith("notifications/"):
            return None  # notifications get no response
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            name = params.get("name")
            args = params.get("arguments", {})
            if not isinstance(args, dict):
                raise ValueError("arguments must be an object")
            if name == "trueup_scan":
                text, bad = _tool_scan(args)
                result = {"content": [{"type": "text", "text": text}],
                          "isError": bad}
            elif name == "trueup_doctor":
                text, _ = _tool_doctor(args)
                result = {"content": [{"type": "text", "text": text}],
                          "isError": False}
            else:
                raise ValueError(f"unknown tool: {name}")
        elif method == "resources/list":
            result = {"resources": []}
        else:
            if is_notification:
                return None
            return _error(rid, -32601, f"method not found: {method}")
        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": rid, "result": result}
    except ValueError as exc:
        return None if is_notification else _error(rid, -32602, str(exc))
    except Exception as e:  # a failed tool call must not kill the server
        if is_notification:
            return None
        return _error(rid, -32603, f"internal error: {e}")


def serve(stdin=None, stdout=None) -> int:
    """JSON-RPC loop.  Injectable streams make the server unit-testable."""
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            resp = _error(None, -32700, "parse error")
        else:
            resp = _dispatch(req)
        if resp is not None:
            stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            stdout.flush()
    return 0
