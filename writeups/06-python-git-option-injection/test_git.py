"""Unit tests for Git option injection prevention and dynamic GIT_ALLOW_PROTOCOL."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from git_guard import (  # noqa: E402
    GitGuardError,
    build_safe_git_clone,
    build_safe_git_ls_remote,
    run_safe_git,
    validate_repo_url,
)


@pytest.mark.parametrize(
    "bad_repo",
    [
        "--upload-pack=id",
        "-u/bin/sh",
        "-c",
        "--config=protocol.ext.allow=always",
        "ext::sh -c id",
        "fd::17/repo",
        "https://user:pass@github.com/org/repo.git",
        "file:///etc/passwd",
        "git://example.com/repo.git",
        "ssh://git@example.com/repo.git",
        "https://github.com/org/repo.git\n--help",
    ],
)
def test_validate_repo_url_blocks_flags_helpers_and_disallowed_schemes(bad_repo: str) -> None:
    with pytest.raises(GitGuardError):
        validate_repo_url(bad_repo)


def test_dynamic_allowed_schemes_controls_git_allow_protocol() -> None:
    spec_https = build_safe_git_ls_remote("https://github.com/org/repo.git")
    assert spec_https.env_overrides["GIT_ALLOW_PROTOCOL"] == "https"

    spec_multi = build_safe_git_ls_remote(
        "http://internal.example/org/repo.git",
        allowed_schemes=frozenset({"https", "http"}),
    )
    assert spec_multi.env_overrides["GIT_ALLOW_PROTOCOL"] == "http:https"

    for forbidden in ("ext", "fd", "file"):
        with pytest.raises(GitGuardError):
            build_safe_git_ls_remote(
                "https://github.com/org/repo.git",
                allowed_schemes=frozenset({"https", forbidden}),
            )


def test_option_terminator_precedes_user_repo_dest_and_ref(tmp_path: Path) -> None:
    dest = tmp_path / "checkout"
    spec = build_safe_git_clone(
        "https://github.com/org/repo.git",
        dest,
        ref="refs/heads/main",
    )

    dash_idx = spec.argv.index("--")
    url_idx = spec.argv.index("https://github.com/org/repo.git")
    dest_idx = spec.argv.index(str(dest))
    assert dash_idx < url_idx < dest_idx
    assert spec.env_overrides["GIT_TERMINAL_PROMPT"] == "0"
    assert spec.env_overrides["GIT_CONFIG_GLOBAL"] == "/dev/null"
    assert spec.env_overrides["GIT_CONFIG_NOSYSTEM"] == "1"


def test_ref_and_dest_reject_leading_dash_and_traversal(tmp_path: Path) -> None:
    for bad_ref in ["--exec=evil", "-b", "main..dev", "heads@{0}", "main.lock", "a//b"]:
        with pytest.raises(GitGuardError):
            build_safe_git_ls_remote("https://github.com/org/repo.git", ref=bad_ref)

    with pytest.raises(GitGuardError):
        build_safe_git_clone("https://github.com/org/repo.git", "-weird-dir")

    # Normal relative or tmp_path directory succeeds.
    ok_spec = build_safe_git_clone("https://github.com/org/repo.git", tmp_path / "clean")
    assert "--" in ok_spec.argv


def test_run_safe_git_forces_shell_false_and_merges_protocol_env() -> None:
    captured: dict[str, object] = {}

    def fake_runner(
        argv: list[str],
        *,
        shell: bool,
        env: dict[str, str],
        capture_output: bool,
        text: bool,
        timeout: float,
        check: bool,
    ) -> subprocess.CompletedProcess[str]:
        captured["argv"] = argv
        captured["shell"] = shell
        captured["env"] = env
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout="", stderr="")

    spec = build_safe_git_ls_remote(
        "https://github.com/org/repo.git",
        ref="main",
        allowed_schemes=frozenset({"https"}),
    )
    res = run_safe_git(
        spec,
        base_env={"PATH": "/usr/bin:/bin", "GIT_ALLOW_PROTOCOL": "ext:file:https"},
        runner=fake_runner,
    )

    assert res.returncode == 0
    assert captured["shell"] is False
    assert captured["argv"] == [
        "git",
        "ls-remote",
        "--exit-code",
        "--",
        "https://github.com/org/repo.git",
        "main",
    ]
    env_sent = captured["env"]
    assert isinstance(env_sent, dict)
    # Spec override replaces permissive inherited GIT_ALLOW_PROTOCOL.
    assert env_sent["GIT_ALLOW_PROTOCOL"] == "https"
    assert env_sent["GIT_CONFIG_GLOBAL"] == "/dev/null"
    assert env_sent["GIT_CONFIG_NOSYSTEM"] == "1"
