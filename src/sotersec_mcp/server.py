"""SoterSec as an MCP server: lets an AI agent ask "is this manifest safe?" or "can I merge this
dependency PR?" with no dashboard. Reads only known manifest files, never arbitrary paths."""

import os
from pathlib import Path
from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from sotersec_mcp.reasons import describe_reasons

DEFAULT_URL = "https://sotersec.gopenux.com"
MAX_BYTES = 5 * 1024 * 1024
MAX_LISTED = 15

ALLOWED_BASENAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "requirements.txt",
        "poetry.lock",
        "pipfile.lock",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
    }
)
SBOM_HINTS = ("sbom", "bom", "cyclonedx", "spdx")

mcp = MCPServer(
    "sotersec",
    instructions=(
        "SoterSec prioritizes vulnerabilities by real exploitation risk (CVSS + EPSS + CISA KEV). "
        "Use scan_manifest on a dependency manifest before adding or upgrading packages, and "
        "pr_verdict on the base and head manifests of a dependency-update PR before merging it. "
        "A verdict of 'unknown' or an incomplete scan means a data source was down: never treat "
        "it as safe."
    ),
)


class SoterSecError(ToolError):
    """An anticipated failure. Being a `ToolError`, its message reaches the model, which is what
    lets an agent fix its own call (wrong path, missing key) instead of seeing a generic crash."""


def _config() -> tuple[str, str]:
    api_key = os.environ.get("SOTERSEC_API_KEY", "").strip()
    if not api_key:
        raise SoterSecError(
            "Falta SOTERSEC_API_KEY. Crea una API key en la configuración de tu proyecto de "
            "SoterSec y expórtala en el entorno del servidor MCP."
        )
    return api_key, os.environ.get("SOTERSEC_URL", DEFAULT_URL).rstrip("/")


def _is_allowed_name(name: str) -> bool:
    lowered = name.lower()
    return lowered in ALLOWED_BASENAMES or (
        lowered.endswith(".json") and any(hint in lowered for hint in SBOM_HINTS)
    )


def validate_manifest_path(raw: str) -> Path:
    """Resolves `raw` and returns it only if it is a real, reasonably sized manifest. The check
    runs on the resolved path, so a symlink named package.json that points at a secret is
    rejected: the contents are uploaded to a remote service."""
    path = Path(raw).expanduser()
    if not path.is_file():
        raise SoterSecError(f"No existe el archivo: {raw}")
    resolved = path.resolve()
    if not _is_allowed_name(path.name) or not _is_allowed_name(resolved.name):
        raise SoterSecError(
            f"'{path.name}' no es un manifiesto de dependencias soportado "
            "(package.json, package-lock.json, pnpm-lock.yaml, requirements.txt, poetry.lock, "
            "Pipfile.lock, pom.xml, build.gradle, o un SBOM CycloneDX/SPDX en JSON)."
        )
    if resolved.stat().st_size > MAX_BYTES:
        raise SoterSecError(f"El archivo supera el tamaño máximo ({MAX_BYTES // (1024 * 1024)}MB).")
    return resolved


async def _request(
    method: str,
    path: str,
    files: dict[str, tuple[str, bytes]] | None = None,
    json_body: dict[str, Any] | None = None,
) -> Any:
    api_key, base_url = _config()
    try:
        async with httpx.AsyncClient(timeout=180) as client:
            response = await client.request(
                method,
                f"{base_url}/api/v1{path}",
                headers={"Authorization": f"Bearer {api_key}"},
                files=files,
                json=json_body,
            )
    except httpx.HTTPError as exc:
        raise SoterSecError(
            f"No se pudo conectar con SoterSec en {base_url}. El servicio público se dio de "
            "baja al terminar el concurso para el que se creó; solo funciona si alojas tu "
            "propia instancia y la indicas con SOTERSEC_URL."
        ) from exc
    if response.status_code == 401:
        raise SoterSecError(
            "SoterSec rechazó la API key. Revisa SOTERSEC_API_KEY (puede estar revocada)."
        )
    if response.status_code >= 400:
        try:
            detail = response.json().get("detail", response.text)
        except ValueError:
            detail = response.text
        raise SoterSecError(f"SoterSec respondió {response.status_code}: {detail}")
    return response.json()


def format_scan(data: dict[str, Any]) -> str:
    counts = data["counts"]
    lines = [
        (f"SoterSec: {data['dependencies_scanned']} dependencias analizadas, "
        f"{len(data['findings'])} hallazgos "
        f"({counts['critical']} critical, {counts['high']} high, "
        f"{counts['medium']} medium, {counts['low']} low).")
    ]
    if not data["complete"]:
        lines.append(
            "ATENCIÓN: análisis incompleto, una fuente de datos no respondió. La lista puede "
            "faltar hallazgos: no lo trates como limpio."
        )
    if data["blocking"]:
        lines.append("Hay hallazgos CRITICAL: conviene resolverlos antes de continuar.")

    for index, finding in enumerate(data["findings"][:MAX_LISTED], start=1):
        evidence = ["KEV" if finding["in_kev"] else None]
        if finding["epss_score"] is not None:
            evidence.append(f"EPSS {finding['epss_score'] * 100:.0f}%")
        fix = f" -> actualizar a {finding['fixed_version']}" if finding["fixed_version"] else ""
        lines.append(
            f"{index}. [{finding['level'].upper()} {finding['score']:.0f}] "
            f"{finding['package']}@{finding['version']} {finding['cve_id']} "
            f"({', '.join(e for e in evidence if e)}){fix}"
        )
    hidden = len(data["findings"]) - MAX_LISTED
    if hidden > 0:
        lines.append(f"(+{hidden} hallazgos más de menor riesgo)")
    return "\n".join(lines)


def format_verdict(data: dict[str, Any]) -> str:
    lines = [
        (f"Veredicto: {data['verdict'].upper()} "
        f"({data['packages_changed']} paquetes cambiados; arregla {len(data['fixed'])} CVEs, "
        f"introduce {len(data['introduced'])}).")
    ]
    if data["verdict"] == "unknown":
        lines.append(
            "Una fuente de datos no respondió y el análisis es incompleto: no es un pase."
        )
    for label, key in (("Introduce", "introduced"), ("Arregla", "fixed")):
        for finding in data[key][:MAX_LISTED]:
            lines.append(
                f"- {label}: {finding['package']} {finding['cve_id']} "
                f"[{finding['level']} {finding['score']:.0f}]"
            )
    return "\n".join(lines)


def format_package_check(data: dict[str, Any]) -> str:
    lines = [f"Veredicto: {data['verdict'].upper()}"]
    for package in data["packages"]:
        version = f"@{package['version']}" if package["version"] else ""
        lines.append(f"- {package['name']}{version} ({package['ecosystem']}): {package['verdict'].upper()}")
        lines.extend(f"    · {reason}" for reason in describe_reasons(package))
        for finding in package["findings"][:MAX_LISTED]:
            lines.append(f"    · {finding['cve_id']} [{finding['level']} {finding['score']:.0f}]")
    if data["verdict"] == "block":
        lines.append("No instales los paquetes marcados BLOCK. Pide otra alternativa o confirma con una persona.")
    elif data["verdict"] == "unknown":
        lines.append("Una fuente de datos no respondió y el análisis es incompleto: no es un pase.")
    return "\n".join(lines)


def _parse_package_spec(spec: str) -> dict[str, str]:
    ecosystem, separator, rest = spec.partition(":")
    name, _, version = rest.rpartition("@") if "@" in rest.lstrip("@") else (rest, "", "")
    if not separator or not ecosystem.strip() or not name.strip():
        raise SoterSecError(
            f"'{spec}' no tiene el formato ecosistema:nombre o ecosistema:nombre@versión "
            "(por ejemplo npm:left-pad@1.3.0 o pip:requests)."
        )
    package = {"ecosystem": ecosystem.strip(), "name": name.strip()}
    if version.strip():
        package["version"] = version.strip()
    return package


@mcp.tool()
async def check_package(ecosystem: str, name: str, version: str = "") -> str:
    """Check ONE package before you install it (npm install, pip install, ...). Verifies that it
    really exists in the registry (a name you invented would fail), how recent the release is,
    whether it is deprecated, and whether it carries known malware or critical CVEs. Returns
    safe, review, block, or unknown. Never install a package that comes back BLOCK, and never
    treat unknown as safe. ecosystem is npm or pip; leave version empty for the latest."""
    package: dict[str, str] = {"ecosystem": ecosystem, "name": name}
    if version:
        package["version"] = version
    data = await _request("POST", "/ci-gate/package-check", json_body={"packages": [package]})
    return format_package_check(data)


@mcp.tool()
async def check_packages(packages: list[str]) -> str:
    """Check several packages before installing them, in one call (up to 20). Each item is
    'ecosystem:name' or 'ecosystem:name@version', for example 'npm:left-pad@1.3.0' or
    'pip:requests'. Returns the worst verdict plus one line per package with the reasons."""
    specs = [_parse_package_spec(spec) for spec in packages]
    data = await _request("POST", "/ci-gate/package-check", json_body={"packages": specs})
    return format_package_check(data)


@mcp.tool()
async def scan_manifest(path: str) -> str:
    """Scan a dependency manifest (package.json, requirements.txt, a lockfile, pom.xml, or a
    CycloneDX/SPDX SBOM) and return its vulnerabilities ranked by real exploitation risk
    (CVSS + EPSS + CISA KEV), with the version that fixes each one. Use it before adding or
    upgrading dependencies. Only known manifest files are accepted."""
    manifest = validate_manifest_path(path)
    data = await _request("POST", "/ci-gate/scan", {"file": (manifest.name, manifest.read_bytes())})
    return format_scan(data)


@mcp.tool()
async def pr_verdict(base_path: str, head_path: str) -> str:
    """Decide whether a dependency-update PR is safe to merge. Pass the manifest as it is on the
    base branch and as it is on the PR branch (same format). Returns which CVEs the change fixes,
    which it introduces, and a verdict: safe, review, block, or unknown (never treat unknown as
    safe)."""
    base = validate_manifest_path(base_path)
    head = validate_manifest_path(head_path)
    data = await _request(
        "POST",
        "/ci-gate/pr-verdict",
        {
            "base_file": (base.name, base.read_bytes()),
            "head_file": (head.name, head.read_bytes()),
        },
    )
    return format_verdict(data)


@mcp.tool()
async def gate_status() -> str:
    """Return the current CI gate status of the project this API key belongs to: whether it has
    unresolved critical vulnerabilities and how many per severity."""
    data = await _request("GET", "/ci-gate/status")
    state = "BLOQUEADO" if data["blocking"] else "OK"
    return (
        f"Estado del proyecto: {state}. Críticas: {data['critical_count']}, "
        f"altas: {data['high_count']}, medias: {data['medium_count']}, bajas: {data['low_count']}."
    )


def main() -> None:
    mcp.run()
