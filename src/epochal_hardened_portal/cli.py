"""CLI entrypoint for running the hardened local LLM & Time Portal proxy."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from epochal_hardened_portal.firewall import (
    DEFAULT_PATHS,
    DEFAULT_PORTAL_TOOL_PATHS,
    FirewallConfig,
    FirewallMode,
    parse_temporal_instant,
)
from epochal_hardened_portal.proxy import HardenedLLMProxyServer


def _parse_aliases(items: Sequence[str]) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"invalid --model-alias {item!r}; expected GUEST=UPSTREAM")
        guest, upstream = item.split("=", 1)
        guest = guest.strip()
        upstream = upstream.strip()
        if not guest or not upstream:
            raise ValueError(f"invalid --model-alias {item!r}; empty model name")
        aliases[guest] = upstream
    return aliases


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="epochal-hardened-proxy",
        description="Hardened local LLM & Time Portal proxy enforcing F-01..F-05 defenses.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Listen host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8787, help="Listen port (default: 8787)")
    parser.add_argument("--as-of", help="UTC cutoff timestamp (ISO-8601 / RFC-3339)")
    parser.add_argument("--as-of-epoch", type=int, help="UTC cutoff Unix epoch seconds")
    parser.add_argument(
        "--upstream-url",
        default=os.environ.get("EPOCHAL_UPSTREAM_URL", "https://api.openai.com"),
        help="Upstream LLM or portal base URL",
    )
    parser.add_argument(
        "--upstream-key-env",
        default=None,
        help="Environment variable holding upstream API key (overrides provider env vars when non-empty)",
    )
    parser.add_argument(
        "--model-alias",
        action="append",
        default=[],
        help="Era-neutral model alias mapping GUEST=UPSTREAM (repeatable)",
    )
    parser.add_argument(
        "--allowed-model",
        action="append",
        default=[],
        help="Allowed upstream or pinned model name (repeatable)",
    )
    parser.add_argument(
        "--mode",
        choices=("reject", "strip"),
        default="reject",
        help="Firewall violation handling mode (default: reject)",
    )
    parser.add_argument(
        "--auth-token",
        default=None,
        help="Optional placeholder token required from sandbox callers",
    )
    parser.add_argument(
        "--portal-tools",
        action="store_true",
        help="Enable proxied portal search/fetch endpoints",
    )
    parser.add_argument(
        "--gemini-paths",
        action="store_true",
        help="Enable Gemini :generateContent and :streamGenerateContent paths",
    )
    parser.add_argument(
        "--strict-fields",
        action="store_true",
        help="Enable strict top-level request JSON field allowlist",
    )
    parser.add_argument(
        "--pin-date",
        action="store_true",
        help="Emit an HTTP Date response header pinned to as_of",
    )
    parser.add_argument(
        "--no-stealth",
        action="store_true",
        help="Include diagnostic violation messages and hardened headers",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    as_of_epoch: int | None = args.as_of_epoch
    if as_of_epoch is None:
        if not args.as_of:
            parser.error("one of --as-of or --as-of-epoch is required")
        parsed = parse_temporal_instant(args.as_of)
        if parsed is None:
            parser.error(f"invalid --as-of timestamp: {args.as_of!r}")
        as_of_epoch = int(parsed.timestamp())

    try:
        aliases = _parse_aliases(args.model_alias)
    except ValueError as exc:
        parser.error(str(exc))

    fw_cfg = FirewallConfig(
        allowed_models=list(args.allowed_model),
        model_aliases=aliases,
        allowed_paths=list(DEFAULT_PATHS),
        portal_tool_paths=list(DEFAULT_PORTAL_TOOL_PATHS) if args.portal_tools else [],
        allow_gemini_paths=bool(args.gemini_paths),
        as_of_epoch=as_of_epoch,
        required_auth_token=args.auth_token,
        reject_compressed_accept_encoding=(args.mode == "reject"),
        strict_field_allowlist=bool(args.strict_fields),
        mode=FirewallMode(args.mode),
    )

    explicit_key = os.environ.get(args.upstream_key_env, "") if args.upstream_key_env else ""
    upstream_key = explicit_key or os.environ.get("OPENAI_API_KEY", "")
    server = HardenedLLMProxyServer(
        upstream_base_url=args.upstream_url,
        as_of_epoch=as_of_epoch,
        upstream_api_key=upstream_key,
        anthropic_api_key=explicit_key or os.environ.get("ANTHROPIC_API_KEY") or upstream_key,
        openai_api_key=explicit_key or os.environ.get("OPENAI_API_KEY") or upstream_key,
        gemini_api_key=explicit_key or os.environ.get("GEMINI_API_KEY") or upstream_key,
        host=args.host,
        port=args.port,
        firewall_config=fw_cfg,
        stealth=not args.no_stealth,
        pin_date_header=bool(args.pin_date),
    )

    server.bind()
    print(
        f"epochal-hardened-proxy listening on http://{args.host}:{server.server_port} "
        f"(as_of_epoch={as_of_epoch}, mode={args.mode}, stealth={not args.no_stealth})",
        file=sys.stderr,
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
