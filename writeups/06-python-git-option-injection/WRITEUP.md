# Python Git option injection and remote helper execution (CWE-88)

## Root cause

Calling `subprocess.run(["git", "clone", repo_url, dest], shell=False)` eliminates shell interpolation, so developers often treat `shell=False` as complete protection against command execution. That assumption misses two capabilities built directly into the `git` binary.

1. `git` parses any positional argument starting with `-` as an option flag even when no shell ran. Passing `--upload-pack=...`, `-u...`, or `-c ...` inside `repo_url`, `ref`, or `dest` executes arbitrary commands or overrides configuration through `git` itself.
2. Even when option parsing is terminated with `--`, `git` supports transport helpers (`ext::...`, `fd::...`) and local/network schemes (`file://`, `ssh://`, `git://`) unless protocols are explicitly constrained in the process environment.

## Why shallow fixes fail under checks

1. Setting `shell=False` stops `/bin/sh` metacharacters (`;`, `$(...)`, backticks), yet passes `--upload-pack=...` directly into `git`'s `argv` parser.
2. Checking `if repo_url.startswith("-")` without inserting `--` misses downstream arguments such as `ref` or `dest_dir`, and fails to block `ext::` helper strings that do not begin with `-`.
3. Validating `https://` in application code while inheriting an unrestricted environment still leaves `git` open to server-side HTTP redirects or global `.gitconfig` URL rewrites (`url.<base>.insteadOf`) pointing to `ext::` or `file://` unless `GIT_ALLOW_PROTOCOL` and config overrides are enforced.

## Verified defensive architecture

`git_guard.py` hardens both `argv` construction and the execution environment.

- `validate_repo_url` rejects control/whitespace bytes, any leading `-` character, any `::` remote-helper separator before the path, userinfo credentials (`@`), and any scheme outside the caller's normalized `allowed_schemes`, and unconditionally blocks `ext`, `fd`, and `file`.
- `validate_ref_name` and `validate_dest_path` reject leading `-`, traversal sequences (`..`), reflog syntax (`@{`), and whitespace/control characters across secondary arguments.
- `build_safe_git_ls_remote` and `build_safe_git_clone` always place `--` strictly before `repo_url`, `dest_dir`, and `ref`.
- `_build_env_overrides` computes `GIT_ALLOW_PROTOCOL` dynamically from the caller's validated `allowed_schemes` (`":".join(sorted(normalized_schemes))`), and sets `GIT_TERMINAL_PROMPT=0`, `GIT_CONFIG_GLOBAL=/dev/null`, and `GIT_CONFIG_NOSYSTEM=1`.
- `run_safe_git` verifies `--` is present in `spec.argv`, enforces `shell=False`, and overrides any permissive `GIT_ALLOW_PROTOCOL` inherited from the parent environment.

## Verification

Run the unit tests directly with `pytest`.

```sh
uv run pytest -v writeups/06-python-git-option-injection/test_git.py
```

The 15 test cases check leading-dash flag blocking, remote helper rejection, dynamic `GIT_ALLOW_PROTOCOL` generation across custom `allowed_schemes`, placement of `--` in `argv`, ref/destination rejection, and environment override precedence under `shell=False`.
