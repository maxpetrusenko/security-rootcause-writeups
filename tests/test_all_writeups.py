"""Unified verification runner across all 6 C, Go, and Python security writeups."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
WRITEUPS_DIR = REPO_ROOT / "writeups"

BANNED_BUZZWORDS = (
    "delve",
    "crucial",
    "leverage",
    "robust",
    "comprehensive",
    "foster",
    "landscape",
    "tapestry",
    "testament",
    "underscore",
    "pivotal",
    "showcase",
    "additionally",
    "furthermore",
    "moreover",
    "ultimately",
    "notably",
    "utilize",
    "facilitate",
    "substrate",
    "wedge",
    "vector",
    "harness",
    "bedrock",
    "flywheel",
    "north star",
)


def _run_c_writeup(subdir: str, expected_summary: str) -> None:
    case_dir = WRITEUPS_DIR / subdir
    try:
        res = subprocess.run(
            ["make", "clean"],
            cwd=case_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr

        test_res = subprocess.run(
            ["make", "test"],
            cwd=case_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        assert test_res.returncode == 0, f"STDOUT:\n{test_res.stdout}\nSTDERR:\n{test_res.stderr}"
        assert expected_summary in test_res.stdout
    finally:
        subprocess.run(
            ["make", "clean"],
            cwd=case_dir,
            capture_output=True,
            text=True,
            check=False,
        )


def _run_python_writeup(subdir: str, test_filename: str) -> None:
    case_dir = WRITEUPS_DIR / subdir
    with tempfile.TemporaryDirectory() as tmp_dir:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-v",
                "-o",
                f"cache_dir={tmp_dir}/pytest_cache",
                test_filename,
            ],
            cwd=case_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"


def test_01_c_integer_wrap_allocation() -> None:
    _run_c_writeup("01-c-integer-wrap-allocation", "PASS: 9/9 C TLV guard tests passed")


def test_02_c_alias_lifetime_uaf() -> None:
    _run_c_writeup("02-c-alias-lifetime-uaf", "PASS: 6/6 C session alias guard tests passed")


def test_03_go_split_lock_toctou() -> None:
    case_dir = WRITEUPS_DIR / "03-go-split-lock-toctou"
    with tempfile.TemporaryDirectory() as tmp_dir:
        gocache = Path(tmp_dir) / "gocache"
        tmpdir = Path(tmp_dir) / "tmp"
        gocache.mkdir()
        tmpdir.mkdir()

        env = dict(os.environ)
        env["GOCACHE"] = str(gocache)
        env["TMPDIR"] = str(tmpdir)
        env["GOTMPDIR"] = str(tmpdir)

        res = subprocess.run(
            ["go", "test", "-v", "-race", "-count=1", "./..."],
            cwd=case_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        assert "PASS" in res.stdout


def test_04_python_ssrf_redirect_pinning() -> None:
    _run_python_writeup("04-python-ssrf-redirect-pinning", "test_ssrf.py")


def test_05_python_archive_symlink_containment() -> None:
    _run_python_writeup("05-python-archive-symlink-containment", "test_tar.py")


def test_06_python_git_option_injection() -> None:
    _run_python_writeup("06-python-git-option-injection", "test_git.py")


def test_repo_docs_prose_and_asset_gate() -> None:
    hero = REPO_ROOT / "docs" / "assets" / "hero.png"
    assert hero.is_file() and hero.stat().st_size > 10000

    markdown_files = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "docs" / "X_POST_DRAFTS.md",
        REPO_ROOT / "docs" / "X_ARTICLE_DRAFT.md",
        REPO_ROOT / "docs" / "FORUM_DRAFTS.md",
        WRITEUPS_DIR / "01-c-integer-wrap-allocation" / "WRITEUP.md",
        WRITEUPS_DIR / "02-c-alias-lifetime-uaf" / "WRITEUP.md",
        WRITEUPS_DIR / "03-go-split-lock-toctou" / "WRITEUP.md",
        WRITEUPS_DIR / "04-python-ssrf-redirect-pinning" / "WRITEUP.md",
        WRITEUPS_DIR / "05-python-archive-symlink-containment" / "WRITEUP.md",
        WRITEUPS_DIR / "06-python-git-option-injection" / "WRITEUP.md",
    ]

    forbidden_chars = ("\u2014", "\u2013", "\u2018", "\u2019", "\u201c", "\u201d")
    bold_colon_re = re.compile(r"\*\*[^*]+:\*\*")
    fence_re = re.compile(r"```.*?```", re.DOTALL)
    inline_code_re = re.compile(r"`[^`]+`")
    url_re = re.compile(r"https?://\S+")
    ing_tail_re = re.compile(r",\s+\w+ing\b")

    for md_path in markdown_files:
        assert md_path.is_file(), f"missing doc: {md_path}"
        text = md_path.read_text(encoding="utf-8")

        for ch in forbidden_chars:
            assert ch not in text, f"forbidden punctuation {ch!r} in {md_path}"
        assert not bold_colon_re.search(text), f"bold-colon header found in {md_path}"

        stripped = url_re.sub("", inline_code_re.sub("CODE", fence_re.sub("", text)))
        assert ":" not in stripped, f"unexpected colon in prose in {md_path}"
        assert not ing_tail_re.search(stripped), f"-ing participial tail found in {md_path}"
        lowered = stripped.lower()
        for word in BANNED_BUZZWORDS:
            assert not re.search(rf"\b{re.escape(word)}\b", lowered), (
                f"banned word {word!r} found in {md_path}"
            )
