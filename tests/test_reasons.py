from sotersec_mcp.guard import decide
from sotersec_mcp.reasons import describe_reasons


def _package(codes: list[str], reasons: list[str], **extra: object) -> dict:
    base = {"name": "x", "ecosystem": "npm", "version": "1.0.0", "verdict": "block",
            "reasons": reasons, "reason_codes": codes, "findings": []}
    base.update(extra)
    return base


class TestDescribeReasons:
    def test_codes_become_spanish(self) -> None:
        package = _package(["not_found"], ["Not found in the npm registry."])

        assert describe_reasons(package) == [
            "No existe en npm. Un nombre sugerido por una IA puede estar inventado."
        ]

    def test_security_placeholder_is_explained(self) -> None:
        package = _package(["security_holding"], ["npm replaced this package"])

        assert "marcador de seguridad" in describe_reasons(package)[0]

    def test_cves_come_from_the_findings(self) -> None:
        findings = [{"cve_id": "CVE-2026-1", "level": "critical", "score": 99}]
        package = _package(["critical_cve"], ["Critical CVE: CVE-2026-1."], findings=findings)

        assert describe_reasons(package) == ["CVE crítico: CVE-2026-1."]

    def test_version_is_named(self) -> None:
        package = _package(["version_missing"], ["Version 9.9.9 does not exist"], version="9.9.9")

        assert "9.9.9" in describe_reasons(package)[0]

    def test_unknown_code_keeps_the_original_text(self) -> None:
        package = _package(["something_new"], ["Something new happened."])

        assert describe_reasons(package) == ["Something new happened."]

    def test_without_codes_the_api_text_is_kept(self) -> None:
        package = {"name": "x", "ecosystem": "npm", "reasons": ["Original."]}

        assert describe_reasons(package) == ["Original."]

    def test_misaligned_codes_fall_back_to_the_api_text(self) -> None:
        package = _package(["not_found", "deprecated"], ["Only one."])

        assert describe_reasons(package) == ["Only one."]

    def test_the_guard_message_speaks_spanish(self) -> None:
        code, message = decide(
            {"verdict": "block", "packages": [_package(["not_found"], ["Not found in the npm registry."])]}
        )

        assert code == 2
        assert "No existe en npm" in message
