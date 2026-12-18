"""The ``kx`` umbrella entry point (stdlib argparse).

The ``auth`` group exposes ``introspect``, ``login``, ``exchange``, and ``assert``; the umbrella
leaves room for future top-level ``kx`` commands. Each leaf command sets ``func``; ``main`` dispatches
and propagates its int return as the process exit code. Argparse's own usage errors exit ``2`` — the
code the spec reserves for that — and with ``--json`` print the same envelope a command's usage error does.
"""

from __future__ import annotations

import argparse
import sys
from typing import Optional, Sequence

from . import assert_cmd, envelope, exchange, introspect, login, rbac


class _ParseError(Exception):
    """argparse found a usage mistake. Raised instead of argparse's own print-and-exit, so ``main`` can
    answer with the one ``--json`` envelope the contract promises."""

    def __init__(self, parser: argparse.ArgumentParser, message: str) -> None:
        super().__init__(message)
        self.parser = parser
        self.message = message


class _Parser(argparse.ArgumentParser):
    """Every parser in the tree: ``add_subparsers`` builds children of the parent's own class."""

    def error(self, message: str):  # type: ignore[override]
        raise _ParseError(self, message)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="kx",
        description="kx auth CLI. Agent-first: every command supports --json and a stable "
        "exit-code contract (0 ok · 1 error · 2 usage · 3 auth-required · 4 denied).",
    )
    groups = parser.add_subparsers(dest="group", metavar="<group>")

    auth = groups.add_parser(
        "auth",
        help="Authentication flows (introspect / login / exchange / assert).",
        description="Authentication flows for kdb+ identity assertion: `introspect`, `login`, "
        "`exchange`, `assert`.",
    )
    auth_commands = auth.add_subparsers(dest="auth_command", metavar="<command>")

    # `--json` is declared once (envelope.json_parent) and inherited by every leaf: the flag selects
    # the envelope, so it belongs to the module that owns the envelope, not to each command.
    json_parent = envelope.json_parent()

    introspect_parser = auth_commands.add_parser(
        "introspect",
        parents=[json_parent],
        help="Validate a bearer token against the configured KX_MCP_AUTH keys.",
        description=introspect.HELP_DESCRIPTION,
        epilog=introspect.HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    introspect.add_arguments(introspect_parser)
    introspect_parser.set_defaults(func=introspect.run)

    login_parser = auth_commands.add_parser(
        "login",
        parents=[json_parent],
        help="Acquire a bearer for an MCP server via server-advertised device-code OAuth.",
        description=login.HELP_DESCRIPTION,
        epilog=login.HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    login.add_arguments(login_parser)
    login_parser.set_defaults(func=login.run)

    exchange_parser = auth_commands.add_parser(
        "exchange",
        parents=[json_parent],
        help="Swap a subject token for a backend-scoped credential (RFC 8693).",
        description=exchange.HELP_DESCRIPTION,
        epilog=exchange.HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    exchange.add_arguments(exchange_parser)
    exchange_parser.set_defaults(func=exchange.run)

    assert_parser = auth_commands.add_parser(
        "assert",
        parents=[json_parent],
        help="Exercise the kdb+ identity-assertion handshake (project a principal; optionally bind it).",
        description=assert_cmd.HELP_DESCRIPTION,
        epilog=assert_cmd.HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    assert_cmd.add_arguments(assert_parser)
    assert_parser.set_defaults(func=assert_cmd.run)

    rbac_parser = groups.add_parser(
        "rbac",
        help="Inspect, test and atomically administer kx.rbac policy.",
        description=rbac.HELP_DESCRIPTION,
        epilog=rbac.HELP_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    rbac_commands = rbac_parser.add_subparsers(dest="rbac_command", metavar="<command>")
    rbac.add_commands(rbac_commands)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = build_parser()
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        args = parser.parse_args(raw)
    except _ParseError as exc:
        # A usage error argparse catches is exit 2 like one a command catches, and with --json it prints
        # the same envelope: a script parsing stdout must never get an empty string.
        if "--json" in raw:
            envelope.emit(argparse.Namespace(json=True), "error", reason=exc.message)
        else:
            exc.parser.print_usage(sys.stderr)
            print(f"{exc.parser.prog}: error: {exc.message}", file=sys.stderr)
        sys.exit(envelope.EXIT_USAGE)
    func = getattr(args, "func", None)
    if func is None:
        # `kx` or `kx auth` with no leaf command — show help and exit as a usage error.
        parser.print_help(sys.stderr)
        sys.exit(envelope.EXIT_USAGE)
    sys.exit(func(args))
