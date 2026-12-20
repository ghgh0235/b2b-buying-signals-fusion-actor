"""Zero-dependency MCP stdio server for B2B Buying Signals Fusion."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.fusion_engine import (
    FusionOptions,
    compact_fusion_record,
    enrich_account_by_domain,
    enrich_funded_startup_record,
)
from src import sec_engine

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "b2b-buying-signals-fusion-mcp", "version": "1.0.0"}

TOOLS = [
    {
        "name": "fuse_b2b_account_signals",
        "description": "Fuse 3-layer tech stack (HTML + DNS Hidden SaaS + ATS JD backend/AI), 7-ATS hiring signals, SEC Form D funding, transparent A+-C Lead Grade, and verifiable evidence for a target company domain.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Target company domain (e.g. 'linear.app', 'clay.com')"},
                "check_sec_funding": {"type": "boolean", "default": True},
                "compact": {"type": "boolean", "default": True},
            },
            "required": ["domain"],
        },
    },
    {
        "name": "discover_funded_startup_signals",
        "description": "Discover freshly funded US startups from SEC Form D, resolve their verified domains, and fuse tech stack, hiring, and Lead Grade in one call.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "days_back": {"type": "integer", "default": 7},
                "max_accounts": {"type": "integer", "default": 5},
                "industry_filter": {"type": "string", "default": ""},
            },
        },
    },
]


def handle_mcp_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "fuse_b2b_account_signals":
            opts = FusionOptions(check_sec_funding=bool(args.get("check_sec_funding", True)))
            res = enrich_account_by_domain(str(args.get("domain") or ""), opts)
            if bool(args.get("compact", True)):
                res = compact_fusion_record(res)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}}
        if name == "discover_funded_startup_signals":
            opts = FusionOptions(
                mode="funded_startup_discovery",
                days_back=int(args.get("days_back", 7)),
                max_accounts=min(10, int(args.get("max_accounts", 5))),
                industry_filter=str(args.get("industry_filter") or ""),
            )
            sec_rows = sec_engine.extract_form_d_filings(
                sec_engine.FormDOptions(
                    days_back=opts.days_back,
                    max_filings=opts.max_accounts,
                    industry_filter=opts.industry_filter,
                    resolve_domains=True,
                )
            )
            rows = [compact_fusion_record(enrich_funded_startup_record(r, opts)) for r in sec_rows]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(rows, indent=2)}]}}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown method: {method}"}}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = handle_mcp_request(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": str(exc)}}) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
