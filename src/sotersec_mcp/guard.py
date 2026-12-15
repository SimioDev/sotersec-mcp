"""Claude Code PreToolUse hook: stops an agent from installing a package that does not exist, is
known malware, or carries a critical CVE, *before* the install command runs. A tool the model may
forget to call is advice; a hook that runs on every Bash command is a guarantee.

Reads the hook event from stdin. Exit code 2 blocks the command and feeds stderr back to the
agent; 0 lets it run. It fails open on purpose (no API key, API down, plan limit): a security aid
that can freeze someone's work gets uninstalled.
"""

import json
import logging
import os
import re
import shlex
import sys
from typing import Any

import httpx

from sotersec_mcp.reasons import describe_reasons

DEFAULT_URL = "https://sotersec.gopenux.com"
TIMEOUT_SECONDS = 20

logging.getLogger("httpx").setLevel(logging.WARNING)

_SEGMENT_SPLIT = re.compile(r"&&|\|\||;|\|")
_JS_MANAGERS = {"npm", "pnpm", "yarn", "bun"}
_JS_INSTALL_VERBS = {"install", "i", "add"}
_PIP_FLAGS_WITH_VALUE = {"-r", "--requirement", "-e", "--editable", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-t", "--target"}
_EXACT_VERSION = re.compile(r"^\d+(\.\d+)*([-+][\w.\-+]*)?$")
_PIP_REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.\-]*)(\[[^\]]*\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([^,;\s]*)")


def _is_non_registry_source(arg: str) -> bool:
    return "://" in arg or arg.startswith(("git+", "github:", "file:", ".", "/", "~")) or arg.endswith(
        (".whl", ".tar.gz", ".tgz", ".zip")
    )


def _js_specs(args: list[str]) -> list[dict[str, str]]:
    specs: list[dict[str, str]] = []
    for arg in args:
        if arg.startswith("-") or _is_non_registry_source(arg):
            continue
        if arg.startswith("@"):
            scope_name, _, version = arg[1:].partition("@")
            name = "@" + scope_name
        else:
            name, _, version = arg.partition("@")
        if not name:
            continue
        spec = {"ecosystem": "npm", "name": name}
        if _EXACT_VERSION.match(version):
            spec["version"] = version
        specs.append(spec)
    return specs


def _pip_specs(args: list[str]) -> list[dict[str, str]]:
    specs: list[dict[str, str]] = []
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in _PIP_FLAGS_WITH_VALUE:
            skip_next = True
            continue
        if arg.startswith("-") or _is_non_registry_source(arg) or "/" in arg:
            continue
        match = _PIP_REQUIREMENT.match(arg)
        if not match:
            continue
        spec = {"ecosystem": "pip", "name": match.group(1)}
        if match.group(3) == "==" and _EXACT_VERSION.match(match.group(4)):
            spec["version"] = match.group(4)
        specs.append(spec)
    return specs


def parse_install_command(command: str) -> list[dict[str, str]]:
    """The packages an install command would add. Empty for anything that installs from a
    lockfile, a requirements file, a path or a URL: those name no registry package to vet."""
    specs: list[dict[str, str]] = []
    for segment in _SEGMENT_SPLIT.split(command):
        try:
            tokens = shlex.split(segment)
        except ValueError:
            continue
        if not tokens:
            continue
        head = tokens[0]
        if head in _JS_MANAGERS and len(tokens) > 1 and tokens[1] in _JS_INSTALL_VERBS:
            specs += _js_specs(tokens[2:])
        elif head in {"pip", "pip3"} and len(tokens) > 1 and tokens[1] == "install":
            specs += _pip_specs(tokens[2:])
        elif head in {"python", "python3"} and tokens[1:4] == ["-m", "pip", "install"]:
            specs += _pip_specs(tokens[4:])
        elif head == "uv" and tokens[1:3] == ["pip", "install"]:
            specs += _pip_specs(tokens[3:])
        elif head == "uv" and len(tokens) > 1 and tokens[1] == "add":
            specs += _pip_specs(tokens[2:])
    return specs


def _describe(package: dict[str, Any]) -> list[str]:
    version = f"@{package['version']}" if package.get("version") else ""
    lines = [f"- {package['name']}{version} ({package['ecosystem']}): {package['verdict'].upper()}"]
    lines.extend(f"    {reason}" for reason in describe_reasons(package))
    return lines


def decide(data: dict[str, Any]) -> tuple[int, str]:
    flagged = [p for p in data["packages"] if p["verdict"] in ("block", "review")]
    lines = [line for package in flagged for line in _describe(package)]

    if data["verdict"] == "block":
        header = "SoterSec bloqueó esta instalación. No instales los paquetes marcados BLOCK; busca otra alternativa o confirma con una persona."
        return 2, "\n".join([header, *lines])
    if data["verdict"] == "review":
        return 0, "\n".join(["SoterSec pide revisar antes de confiar en estos paquetes:", *lines])
    if data["verdict"] == "unknown":
        return 0, "SoterSec: una fuente de datos no respondió y el análisis es incompleto, así que esto no es un pase."
    return 0, ""


def run(raw_event: str) -> int:
    try:
        event = json.loads(raw_event)
    except ValueError:
        return 0
    if not isinstance(event, dict) or event.get("tool_name") != "Bash":
        return 0

    command = (event.get("tool_input") or {}).get("command", "")
    specs = parse_install_command(command) if isinstance(command, str) else []
    api_key = os.environ.get("SOTERSEC_API_KEY", "")
    if not specs or not api_key:
        return 0

    base_url = os.environ.get("SOTERSEC_URL", DEFAULT_URL).rstrip("/")
    try:
        response = httpx.post(
            f"{base_url}/api/v1/ci-gate/package-check",
            headers={"Authorization": f"Bearer {api_key}"},
            json={"packages": specs[:20]},
            timeout=TIMEOUT_SECONDS,
        )
    except httpx.HTTPError:
        print("SoterSec no pudo comprobar los paquetes (sin conexión). La instalación sigue.", file=sys.stderr)
        return 0

    if response.status_code != 200:
        print(
            f"SoterSec no pudo comprobar los paquetes (respuesta {response.status_code}). La instalación sigue.",
            file=sys.stderr,
        )
        return 0

    code, message = decide(response.json())
    if message:
        print(message, file=sys.stderr)
    return code


def main() -> None:
    sys.exit(run(sys.stdin.read()))
