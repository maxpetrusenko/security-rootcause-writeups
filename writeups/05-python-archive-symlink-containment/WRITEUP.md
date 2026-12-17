# Python archive extraction symlink and traversal containment (CWE-22 and CWE-59)

## Root cause

Archive extractors often inspect `member.name` with lexical checks such as `if ".." in member.name` or verify `os.path.abspath(target).startswith(dest)` before writing to disk. Those checks fail against three distinct mechanisms.

1. A symlink entry inside the archive (for example `sub -> /outside/dir`) carries an innocent member name with zero `..` segments. Once extracted, any later entry like `sub/file.txt` traverses outside `dest` through the newly created symlink.
2. A hardlink entry (`tarfile.LNKTYPE`) can point outside the extraction root without a symlink and bypasses symlink-only filters.
3. A prefix check without trailing path boundary (`startswith("/tmp/extract")`) matches sibling directories such as `/tmp/extract_sibling`.

## Why shallow fixes fail under checks

1. Calling `os.path.abspath(os.path.join(dest, name))` before extraction does not resolve symlinks already present on disk inside `dest`, and `abspath` fails if an archive member mixes symlinks across extraction order.
2. Checking only `member.issym()` ignores `member.islnk()` (hardlinks), FIFO devices, character devices, and pre-existing symlinks planted in the extraction target directory.
3. Opening files with standard `open(path, "wb")` follows a final-component symlink at open time unless `os.O_NOFOLLOW` and `os.O_EXCL` are enforced at the syscall boundary.

## Verified defensive architecture

`tar_guard.py` enforces four layers of filesystem containment before and during extraction.

- `_validate_member_rel_parts` rejects empty names, NUL bytes, backslashes, any leading `/`, Windows drive letters, `.` and `..` segments, and non-canonical relative paths.
- `safe_extract_tar` allows only regular files (`isreg()`) and directories (`isdir()`). It rejects every symlink, hardlink, FIFO, and device entry while capping both member count and total extracted byte volume.
- `_ensure_safe_dir_chain` creates and walks every relative directory component under `os.path.realpath(dest_dir)`. It runs `os.lstat` on each component to reject pre-existing symlinks and checks `os.path.commonpath([dest_root, resolved]) == dest_root`.
- Regular file creation uses `os.open(target_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)`, validates `stat.S_ISREG` on the opened descriptor via `os.fstat`, strips setuid/setgid/sticky bits, and re-verifies `os.path.commonpath` on `os.path.realpath(target_path)`.

## Verification

Run the extraction guard tests directly with `pytest`.

```sh
uv run pytest -v writeups/05-python-archive-symlink-containment/test_tar.py
```

The 12 test cases verify normal extraction with setuid stripping, traversal and non-canonical paths, prefix sibling collision resistance, symlink and hardlink member rejection, pre-existing symlink directory detection, `O_NOFOLLOW` target protection, and special-file/size-limit enforcement.
