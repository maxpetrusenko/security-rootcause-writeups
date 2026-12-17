# Security policy

## Scope and defensive intent

This repository contains defensive root-cause analysis writeups, fixed reference implementations, and unit tests in C, Go, and Python. All examples validate safe boundaries locally against synthetic inputs with zero external network targets and zero weaponized exploit payloads.

## Reporting an issue

If you find a bug in any reference guard or test fixture, open a private report before posting a public issue.

- Use GitHub security advisories on this repository for bypasses in the reference guards.
- Include the affected file path, minimal reproducing input, and observed output.
- Test examples only in isolated local environments.
