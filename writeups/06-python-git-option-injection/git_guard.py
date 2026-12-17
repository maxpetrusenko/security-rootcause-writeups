"""Git argument and transport guard preventing option injection and unsafe remote helpers."""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_ALLOWED_SCHEMES = frozenset({"https"})
PERMITTED_SCHEME_POOL = frozenset({"https", "http", "ssh", "git"})
FORBIDDEN_HELPERS = frozenset({"ext", "fd", "file"})


class GitGuardError(ValueError):
    """Raised when a Git URL, ref, destination, or scheme configuration fails validation."""


@dataclass(frozen=True)
class GitCommandSpec:
    argv: tuple[str, ...]
    env_overrides: dict[str, str]
    repo_url: str


RunnerFn = Callable[..., subprocess.CompletedProcess[str]]


def _has_control_or_whitespace(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value)


def normalize_allowed_schemes(allowed_schemes: frozenset[str] | set[str]) -> frozenset[str]:
    """Validate and normalize caller-provided URL schemes for GIT_ALLOW_PROTOCOL."""
    if not allowed_schemes:
        raise GitGuardError("allowed_schemes must not be empty")

    normalized: set[str] = set()
    for raw_scheme in allowed_schemes:
        scheme = raw_scheme.strip().lower()
        if not scheme or scheme in FORBIDDEN_HELPERS or scheme not in PERMITTED_SCHEME_POOL:
            raise GitGuardError(f"scheme is not permitted in allowlist: {raw_scheme!r}")
        normalized.add(scheme)

    return frozenset(normalized)


def validate_repo_url(
    repo_url: str,
    *,
    allowed_schemes: frozenset[str] = DEFAULT_ALLOWED_SCHEMES,
) -> tuple[str, frozenset[str]]:
    """Validate a repository URL against option prefixes, remote helpers, and allowed schemes."""
    normalized_schemes = normalize_allowed_schemes(allowed_schemes)

    if not repo_url or _has_control_or_whitespace(repo_url):
        raise GitGuardError("empty repository URL or control/whitespace characters rejected")

    if repo_url.startswith("-"):
        raise GitGuardError("leading dash rejected to block Git option injection")

    # Reject remote helper syntax (for example ext:: or fd::) before URL parsing.
    prefix_before_slash = repo_url.split("/", 1)[0]
    if "::" in prefix_before_slash:
        raise GitGuardError("Git remote-helper '::' syntax is forbidden")

    parsed = urlsplit(repo_url)
    scheme = parsed.scheme.lower()
    if not scheme or scheme not in normalized_schemes:
        raise GitGuardError(f"repository scheme {parsed.scheme!r} is not allowed")

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise GitGuardError("userinfo in repository URL is forbidden")

    host = parsed.hostname or ""
    if not host or host.startswith("-"):
        raise GitGuardError("missing or invalid repository host")

    if not parsed.path or parsed.path == "/":
        raise GitGuardError("repository path must not be empty")

    return repo_url, normalized_schemes


def validate_ref_name(ref: str) -> str:
    """Validate a Git branch or tag reference against dash prefixes and traversal tokens."""
    if not ref or _has_control_or_whitespace(ref):
        raise GitGuardError("empty ref or control/whitespace characters rejected")
    if ref.startswith("-") or ref.startswith("/") or ref.endswith("/"):
        raise GitGuardError(f"unsafe ref boundary: {ref!r}")
    if ".." in ref or "@{" in ref or ref.endswith(".lock") or "//" in ref:
        raise GitGuardError(f"disallowed ref sequence: {ref!r}")
    return ref


def validate_dest_path(dest_dir: Path | str) -> str:
    """Validate a clone destination path so it cannot be interpreted as a Git flag."""
    raw = str(dest_dir)
    if not raw or _has_control_or_whitespace(raw):
        raise GitGuardError("empty or whitespace/control destination path rejected")
    if raw.startswith("-"):
        raise GitGuardError("destination path must not start with '-'")
    return raw


def _build_env_overrides(normalized_schemes: frozenset[str]) -> dict[str, str]:
    allow_protocol = ":".join(sorted(normalized_schemes))
    return {
        "GIT_ALLOW_PROTOCOL": allow_protocol,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
    }


def build_safe_git_ls_remote(
    repo_url: str,
    ref: str | None = None,
    *,
    allowed_schemes: frozenset[str] = DEFAULT_ALLOWED_SCHEMES,
) -> GitCommandSpec:
    """Build a shell=False git ls-remote invocation with `--` and dynamic GIT_ALLOW_PROTOCOL."""
    clean_url, normalized_schemes = validate_repo_url(repo_url, allowed_schemes=allowed_schemes)
    argv: list[str] = ["git", "ls-remote", "--exit-code", "--", clean_url]
    if ref is not None:
        argv.append(validate_ref_name(ref))

    return GitCommandSpec(
        argv=tuple(argv),
        env_overrides=_build_env_overrides(normalized_schemes),
        repo_url=clean_url,
    )


def build_safe_git_clone(
    repo_url: str,
    dest_dir: Path | str,
    *,
    ref: str | None = None,
    depth: int = 1,
    allowed_schemes: frozenset[str] = DEFAULT_ALLOWED_SCHEMES,
) -> GitCommandSpec:
    """Build a shell=False git clone invocation with `--` and dynamic GIT_ALLOW_PROTOCOL."""
    if depth < 1:
        raise GitGuardError("clone depth must be >= 1")

    clean_url, normalized_schemes = validate_repo_url(repo_url, allowed_schemes=allowed_schemes)
    clean_dest = validate_dest_path(dest_dir)
    argv: list[str] = ["git", "clone", "--depth", str(depth)]
    if ref is not None:
        argv.extend(["--branch", validate_ref_name(ref)])
    argv.extend(["--", clean_url, clean_dest])

    return GitCommandSpec(
        argv=tuple(argv),
        env_overrides=_build_env_overrides(normalized_schemes),
        repo_url=clean_url,
    )


def run_safe_git(
    spec: GitCommandSpec,
    *,
    base_env: dict[str, str] | None = None,
    runner: RunnerFn = subprocess.run,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    """Execute a validated GitCommandSpec with shell=False and restricted protocol environment."""
    if "--" not in spec.argv:
        raise GitGuardError("GitCommandSpec missing '--' option terminator")

    env = dict(base_env) if base_env is not None else {}
    env.update(spec.env_overrides)

    return runner(
        list(spec.argv),
        shell=False,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
