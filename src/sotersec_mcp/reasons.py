from typing import Any

MAX_CVES = 3


def _cves(package: dict[str, Any], levels: tuple[str, ...]) -> list[str]:
    return [f["cve_id"] for f in package.get("findings", []) if f.get("level") in levels]


def _text(code: str, package: dict[str, Any]) -> str | None:
    ecosystem = package.get("ecosystem", "")
    criticals = _cves(package, ("critical",))
    serious = _cves(package, ("high", "medium"))
    minor = _cves(package, ("low",))
    templates = {
        "not_found": f"No existe en {ecosystem}. Un nombre sugerido por una IA puede estar inventado.",
        "version_missing": f"La versión {package.get('version')} no existe en {ecosystem}.",
        "security_holding": (
            "npm sustituyó este paquete por un marcador de seguridad: "
            "el original se retiró por contenido malicioso."
        ),
        "malware": "Hay un aviso de malware conocido para este paquete.",
        "critical_cve": f"CVE crítico: {', '.join(criticals[:MAX_CVES])}.",
        "high_cves": f"{len(serious)} CVEs de severidad alta o media (el peor: {serious[0] if serious else ''}).",
        "cooldown": "Se publicó hace muy poco. Conviene esperar unos días antes de adoptarlo.",
        "deprecated": "Sus mantenedores lo marcaron como obsoleto.",
        "low_cves": f"Nota: {len(minor)} CVEs conocidos, todos con riesgo real bajo.",
        "incomplete": "Una fuente de datos no respondió, así que la comprobación quedó incompleta.",
    }
    return templates.get(code)


def describe_reasons(package: dict[str, Any]) -> list[str]:
    """The reasons in Spanish when the API sent stable codes, the API's own text otherwise."""
    reasons: list[str] = list(package.get("reasons", []))
    codes: list[str] = list(package.get("reason_codes", []))
    if len(codes) != len(reasons):
        return reasons
    return [_text(code, package) or original for code, original in zip(codes, reasons, strict=True)]
