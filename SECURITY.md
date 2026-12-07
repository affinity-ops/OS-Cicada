# Security Policy

Affinity Ops takes the security of **OS-Cicada** seriously — especially across our cryptographic and post-quantum (`ML-DSA-87`, `SLH-DSA`, `ML-KEM-1024`, plus backward-compatible `ML-DSA-65` / `ML-KEM-768`), gateway enforcement, and mobile CIBA signing components. We welcome responsible disclosure from security researchers and the broader community.

## Supported Versions

Security updates are applied to the latest release series and the `main` branch:

| Version | Supported |
| ------- | --------- |
| `main`  | Yes       |
| `1.1.x` | Yes       |
| `1.0.x` | Yes       |
| `< 1.0` | No        |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues or pull requests.**

Report suspected vulnerabilities privately using either of the following channels:

1. **Dedicated Security Mailbox:** [security@affinitysmartai.co.uk](mailto:security@affinitysmartai.co.uk)
2. **GitHub Private Vulnerability Reporting:** [Submit a private advisory](https://github.com/affinity-ops/OS-Cicada/security/advisories/new)

### What to Include

To help us triage and remediate quickly, please include as much of the following as practical:

- Affected component(s) and file path(s) (e.g., `Sentry_Gateway/`, `Sentry_Gateway/pkg/pqc/`, `Ciba_Flutter_App/`, `Core_API/`)
- Commit SHA or release tag (e.g., `v1.0.6`)
- Description of the issue and potential security impact
- Minimal reproduction steps, test case, or proof-of-concept (if available)
- Your preferred disclosure timeline and how you would like to be credited (if at all)

## Response & Coordinated Disclosure

We commit to the following response targets for valid private security reports:

- **Acknowledgement:** Within **48 hours** of receipt.
- **Triage & Assessment:** Within **5 business days**, confirming whether the finding affects current branches/releases and outlining our remediation plan.
- **Remediation & Verification:** Security fixes are paired with regression tests — including `-std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined` negative and fault-injection suites for the native C/JNI `liboqs` bridges (`Ciba_Flutter_App/test/native/test_oqs_bridges.c`, 20 suites in CI) — and published promptly.
- **Coordinated Disclosure:** We support a standard 90-day disclosure window or any mutually agreed academic/research embargo timeline. Once a fix is published, we are happy to credit researchers in release notes and security advisories with their consent.

## Scope

In-scope security areas include (but are not limited to):

- Cryptographic and Post-Quantum Cryptography (PQC) implementations (`Sentry_Gateway/pkg/pqc/`, `liboqs` JNI/C bridges in `Ciba_Flutter_App`)
- Authentication, CIBA / HITL decision signing, and session/key management
- Policy enforcement, taint tracking, deobfuscation, and gateway bypasses (`Sentry_Gateway`)
- Memory safety, input validation, and FFI/JNI boundary hardening
- Privilege escalation, injection, SSRF, and cross-tenant isolation flaws

## Safe Harbor

We support good-faith security research conducted on your own local instances or copies of the source code in accordance with this policy. Please do not target third-party deployments or production infrastructure without explicit authorization.
