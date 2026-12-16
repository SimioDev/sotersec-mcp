import httpx
import pytest
import respx

from sotersec_mcp import server
from sotersec_mcp.server import (
    SoterSecError,
    check_package,
    check_packages,
    format_package_check,
    format_scan,
    format_verdict,
    gate_status,
    pr_verdict,
    scan_manifest,
    validate_manifest_path,
)

BASE = "https://sotersec.test"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOTERSEC_API_KEY", "sstk_test")
    monkeypatch.setenv("SOTERSEC_URL", BASE)


class TestValidateManifestPath:
    def test_accepts_a_known_manifest(self, tmp_path) -> None:
        manifest = tmp_path / "package.json"
        manifest.write_text("{}")

        assert validate_manifest_path(str(manifest)) == manifest.resolve()

    def test_accepts_an_sbom_json(self, tmp_path) -> None:
        sbom = tmp_path / "app.cyclonedx.json"
        sbom.write_text("{}")

        assert validate_manifest_path(str(sbom)) == sbom.resolve()

    def test_rejects_a_file_that_is_not_a_manifest(self, tmp_path) -> None:
        secret = tmp_path / "id_rsa"
        secret.write_text("-----BEGIN PRIVATE KEY-----")

        with pytest.raises(SoterSecError, match="manifiesto"):
            validate_manifest_path(str(secret))

    def test_rejects_a_symlink_named_like_a_manifest_that_points_elsewhere(self, tmp_path) -> None:
        secret = tmp_path / "id_rsa"
        secret.write_text("-----BEGIN PRIVATE KEY-----")
        disguised = tmp_path / "package.json"
        disguised.symlink_to(secret)

        with pytest.raises(SoterSecError, match="manifiesto"):
            validate_manifest_path(str(disguised))

    def test_rejects_a_missing_file(self, tmp_path) -> None:
        with pytest.raises(SoterSecError, match="No existe"):
            validate_manifest_path(str(tmp_path / "package.json"))

    def test_rejects_an_oversized_file(self, tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server, "MAX_BYTES", 5)
        big = tmp_path / "requirements.txt"
        big.write_text("a" * 10)

        with pytest.raises(SoterSecError, match="tamaño"):
            validate_manifest_path(str(big))


SCAN_BODY = {
    "complete": True,
    "dependencies_scanned": 12,
    "blocking": True,
    "counts": {"critical": 1, "high": 0, "medium": 0, "low": 0},
    "findings": [
        {
            "package": "lodash",
            "version": "4.17.0",
            "ecosystem": "npm",
            "cve_id": "CVE-2024-0001",
            "level": "critical",
            "score": 91.2,
            "in_kev": True,
            "epss_score": 0.9,
            "fixed_version": "4.17.21",
        }
    ],
}


class TestFormatting:
    def test_scan_summary_names_the_fix_and_the_evidence(self) -> None:
        text = format_scan(SCAN_BODY)

        assert "lodash@4.17.0" in text
        assert "CVE-2024-0001" in text
        assert "4.17.21" in text
        assert "KEV" in text

    def test_incomplete_scan_is_never_presented_as_clean(self) -> None:
        text = format_scan({**SCAN_BODY, "complete": False, "findings": [], "blocking": False,
                            "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0}})

        assert "incompleto" in text.lower()

    def test_verdict_lists_what_it_fixes_and_introduces(self) -> None:
        text = format_verdict(
            {
                "verdict": "block",
                "packages_changed": 1,
                "fixed": [],
                "introduced": [
                    {"package": "left", "ecosystem": "npm", "cve_id": "CVE-2026-1",
                     "level": "critical", "score": 90.0}
                ],
            }
        )

        assert "BLOCK" in text
        assert "CVE-2026-1" in text


class TestTools:
    @respx.mock
    async def test_scan_manifest_uploads_the_file_with_the_api_key(self, tmp_path) -> None:
        manifest = tmp_path / "package.json"
        manifest.write_text('{"dependencies": {}}')
        route = respx.post(f"{BASE}/api/v1/ci-gate/scan").mock(
            return_value=httpx.Response(200, json=SCAN_BODY)
        )

        text = await scan_manifest(str(manifest))

        assert route.calls.last.request.headers["authorization"] == "Bearer sstk_test"
        assert "CVE-2024-0001" in text

    @respx.mock
    async def test_pr_verdict_uploads_both_files(self, tmp_path) -> None:
        base = tmp_path / "base" / "requirements.txt"
        head = tmp_path / "head" / "requirements.txt"
        base.parent.mkdir()
        head.parent.mkdir()
        base.write_text("left==1.0.0\n")
        head.write_text("left==2.0.0\n")
        route = respx.post(f"{BASE}/api/v1/ci-gate/pr-verdict").mock(
            return_value=httpx.Response(
                200, json={"verdict": "safe", "packages_changed": 1, "fixed": [], "introduced": []}
            )
        )

        text = await pr_verdict(str(base), str(head))

        body = route.calls.last.request.content
        assert b'name="base_file"' in body and b'name="head_file"' in body
        assert "SAFE" in text

    @respx.mock
    async def test_gate_status_reports_blocking(self) -> None:
        respx.get(f"{BASE}/api/v1/ci-gate/status").mock(
            return_value=httpx.Response(
                200,
                json={"blocking": True, "critical_count": 2, "high_count": 0, "medium_count": 0,
                      "low_count": 0, "blocking_vulnerabilities": []},
            )
        )

        assert "2" in await gate_status()

    @respx.mock
    async def test_unreachable_service_gives_a_clear_error(self) -> None:
        respx.get(f"{BASE}/api/v1/ci-gate/status").mock(side_effect=httpx.ConnectError("down"))

        with pytest.raises(server.SoterSecError, match="se dio de baja"):
            await gate_status()

    @respx.mock
    async def test_an_invalid_api_key_gives_an_actionable_error(self, tmp_path) -> None:
        manifest = tmp_path / "package.json"
        manifest.write_text("{}")
        respx.post(f"{BASE}/api/v1/ci-gate/scan").mock(
            return_value=httpx.Response(401, json={"detail": "Invalid API key."})
        )

        with pytest.raises(SoterSecError, match="SOTERSEC_API_KEY"):
            await scan_manifest(str(manifest))

    async def test_missing_api_key_is_reported_before_any_request(
        self, tmp_path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("SOTERSEC_API_KEY")
        manifest = tmp_path / "package.json"
        manifest.write_text("{}")

        with pytest.raises(SoterSecError, match="SOTERSEC_API_KEY"):
            await scan_manifest(str(manifest))


class TestProtocolLevel:
    async def test_the_model_sees_why_a_call_failed_not_a_generic_crash(self, tmp_path) -> None:
        from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError

        secret = tmp_path / "id_rsa"
        secret.write_text("x")

        with pytest.raises(ToolError, match="no es un manifiesto") as raised:
            await server.mcp.call_tool("scan_manifest", {"path": str(secret)})

        assert not isinstance(raised.value, UnexpectedToolError)


PACKAGE_BLOCK = {
    "verdict": "block",
    "summary_markdown": "x",
    "packages": [
        {
            "name": "fastjson-utils-pro", "ecosystem": "npm", "version": None, "verdict": "block",
            "reasons": ["Not found in the npm registry. A name suggested by an AI model may have been invented."],
            "findings": [],
        },
        {
            "name": "left-pad", "ecosystem": "npm", "version": "1.3.0", "verdict": "safe",
            "reasons": [], "findings": [],
        },
    ],
}


class TestPackageCheck:
    def test_block_tells_the_agent_not_to_install(self) -> None:
        text = format_package_check(PACKAGE_BLOCK)

        assert "BLOCK" in text
        assert "fastjson-utils-pro" in text
        assert "invented" in text
        assert "No instales" in text

    def test_unknown_is_never_presented_as_a_pass(self) -> None:
        text = format_package_check(
            {"verdict": "unknown", "summary_markdown": "", "packages": []}
        )

        assert "no es un pase" in text.lower()

    def test_safe_gives_the_green_light(self) -> None:
        text = format_package_check(
            {"verdict": "safe", "summary_markdown": "", "packages": [PACKAGE_BLOCK["packages"][1]]}
        )

        assert "SAFE" in text
        assert "No instales" not in text

    @respx.mock
    async def test_check_package_posts_one_package_with_the_api_key(self) -> None:
        route = respx.post(f"{BASE}/api/v1/ci-gate/package-check").mock(
            return_value=httpx.Response(200, json=PACKAGE_BLOCK)
        )

        text = await check_package("npm", "fastjson-utils-pro")

        request = route.calls.last.request
        assert request.headers["authorization"] == "Bearer sstk_test"
        assert b'"name":"fastjson-utils-pro"' in request.content.replace(b" ", b"")
        assert "BLOCK" in text

    @respx.mock
    async def test_check_packages_sends_the_whole_batch(self) -> None:
        route = respx.post(f"{BASE}/api/v1/ci-gate/package-check").mock(
            return_value=httpx.Response(200, json=PACKAGE_BLOCK)
        )

        await check_packages(["npm:left-pad@1.3.0", "pip:requests"])

        sent = route.calls.last.request.content.replace(b" ", b"")
        assert b'"name":"left-pad"' in sent and b'"version":"1.3.0"' in sent
        assert b'"ecosystem":"pip"' in sent and b'"name":"requests"' in sent

    async def test_a_malformed_spec_gives_an_actionable_error(self) -> None:
        with pytest.raises(SoterSecError, match="ecosistema:nombre"):
            await check_packages(["left-pad"])
