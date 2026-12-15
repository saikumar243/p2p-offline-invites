# Security policy

**This is an experimental research prototype. It has not been audited.**
Do not use it to protect anything that matters. The protocol is a custom composition of
standard primitives (Ed25519, X25519, HKDF, ChaCha20-Poly1305) and may contain design flaws.

## Reporting a vulnerability
Please use GitHub's **private vulnerability reporting** (Security tab, then "Report a vulnerability").
Please do not file public issues for exploitable bugs.

## Scope
Forgery, replay, expiry bypass, and metadata leaks beyond those listed in `docs/threat-model.md`.
