import json

import httpx
import pytest
import respx

from sotersec_mcp import guard
from sotersec_mcp.guard import decide, parse_install_command

BASE = "https://sotersec.test"


class TestParseInstallCommand:
    def test_npm_install_with_versions_and_flags(self) -> None:
        assert parse_install_command("npm install left-pad@1.3.0 lodash --save-dev") == [
            {"ecosystem": "npm", "name": "left-pad", "version": "1.3.0"},
            {"ecosystem": "npm", "name": "lodash"},
        ]

    def test_scoped_package_keeps_its_scope(self) -> None:
        assert parse_install_command("npm i @types/node@20.1.0") == [
            {"ecosystem": "npm", "name": "@types/node", "version": "20.1.0"}
        ]

    @pytest.mark.parametrize("cmd", ["pnpm add zod", "yarn add zod", "bun add zod", "npm add zod"])
    def test_other_js_package_managers(self, cmd: str) -> None:
        assert parse_install_command(cmd) == [{"ecosystem": "npm", "name": "zod"}]

    def test_pip_install_extracts_name_and_pinned_version(self) -> None:
        assert parse_install_command("pip install requests==2.31.0 'flask>=2.0' -U") == [
            {"ecosystem": "pip", "name": "requests", "version": "2.31.0"},
            {"ecosystem": "pip", "name": "flask"},
        ]

    @pytest.mark.parametrize(
        "cmd", ["python -m pip install attrs", "pip3 install attrs", "uv pip install attrs", "uv add attrs"]
    )
    def test_pip_variants(self, cmd: str) -> None:
        assert parse_install_command(cmd) == [{"ecosystem": "pip", "name": "attrs"}]

    def test_installing_from_a_lockfile_or_requirements_names_nothing(self) -> None:
        assert parse_install_command("npm install") == []
        assert parse_install_command("npm ci") == []
        assert parse_install_command("pip install -r requirements.txt") == []

    def test_urls_paths_and_git_sources_are_ignored(self) -> None:
        assert parse_install_command("pip install git+https://x/y.git ./local ../other") == []
        assert parse_install_command("npm install github:user/repo file:../x https://x/y.tgz") == []

    def test_commands_chained_with_and_are_all_inspected(self) -> None:
        assert parse_install_command("cd app && npm install zod; pip install attrs") == [
            {"ecosystem": "npm", "name": "zod"},
            {"ecosystem": "pip", "name": "attrs"},
        ]

    def test_unrelated_commands_are_ignored(self) -> None:
        assert parse_install_command("ls -la && git status") == []
        assert parse_install_command("npm run build") == []


class TestDecide:
    def test_block_stops_the_command_with_a_reason_for_the_agent(self) -> None:
        code, message = decide(
            {"verdict": "block", "packages": [{"name": "evil", "ecosystem": "npm", "version": None,
             "verdict": "block", "reasons": ["Known malware advisory: MAL-1."], "findings": []}]}
        )

        assert code == 2
        assert "evil" in message and "MAL-1" in message

    def test_review_lets_the_command_run_but_warns(self) -> None:
        code, message = decide(
            {"verdict": "review", "packages": [{"name": "fresh", "ecosystem": "npm", "version": "1.0.0",
             "verdict": "review", "reasons": ["Published 1 days ago."], "findings": []}]}
        )

        assert code == 0
        assert "fresh" in message

    def test_safe_is_silent(self) -> None:
        assert decide({"verdict": "safe", "packages": []}) == (0, "")

    def test_unknown_lets_it_run_but_says_the_check_was_incomplete(self) -> None:
        code, message = decide({"verdict": "unknown", "packages": []})

        assert code == 0
        assert "incompleto" in message.lower()


class TestMain:
    @respx.mock
    def test_blocks_an_install_of_an_invented_package(self, monkeypatch, capsys) -> None:
        monkeypatch.setenv("SOTERSEC_API_KEY", "sstk_test")
        monkeypatch.setenv("SOTERSEC_URL", BASE)
        respx.post(f"{BASE}/api/v1/ci-gate/package-check").mock(
            return_value=httpx.Response(200, json={"verdict": "block", "packages": [
                {"name": "ghost-lib", "ecosystem": "npm", "version": None, "verdict": "block",
                 "reasons": ["Not found in the npm registry."], "findings": []}]})
        )
        event = {"tool_name": "Bash", "tool_input": {"command": "npm install ghost-lib"}}

        code = guard.run(json.dumps(event))

        assert code == 2
        assert "ghost-lib" in capsys.readouterr().err

    def test_non_install_commands_never_call_the_api(self, monkeypatch) -> None:
        monkeypatch.setenv("SOTERSEC_API_KEY", "sstk_test")
        event = {"tool_name": "Bash", "tool_input": {"command": "ls"}}

        assert guard.run(json.dumps(event)) == 0

    def test_other_tools_are_ignored(self) -> None:
        assert guard.run(json.dumps({"tool_name": "Read", "tool_input": {}})) == 0

    def test_without_an_api_key_it_never_blocks_the_developer(self, monkeypatch) -> None:
        monkeypatch.delenv("SOTERSEC_API_KEY", raising=False)
        event = {"tool_name": "Bash", "tool_input": {"command": "npm install zod"}}

        assert guard.run(json.dumps(event)) == 0

    @respx.mock
    def test_an_api_outage_fails_open_so_work_is_not_halted(self, monkeypatch, capsys) -> None:
        monkeypatch.setenv("SOTERSEC_API_KEY", "sstk_test")
        monkeypatch.setenv("SOTERSEC_URL", BASE)
        respx.post(f"{BASE}/api/v1/ci-gate/package-check").mock(side_effect=httpx.ConnectError("down"))
        event = {"tool_name": "Bash", "tool_input": {"command": "npm install zod"}}

        assert guard.run(json.dumps(event)) == 0
        assert "no pudo comprobar" in capsys.readouterr().err.lower()

    def test_garbage_input_is_ignored(self) -> None:
        assert guard.run("not json") == 0


def test_it_does_not_print_http_request_logs_into_the_agent_message(monkeypatch, capsys) -> None:
    import logging

    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING
