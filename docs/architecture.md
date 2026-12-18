# Architecture

| Module | Role |
|---|---|
| `identity.py` | Ed25519 signing + X25519 key bundle; `peer_id` is a hash of the bundle (self-certifying) |
| `seal.py` | Anonymous sealed box with AAD |
| `invite.py` | Link format, `verify_link`, `build_redemption`, `open_receipt`, `InviteManager` (create, process, poll, revoke) |
| `ledger.py` | Persistent invite state with atomic writes and pruning |
| `mailbox.py` | In-process untrusted mailbox model (TTL, caps) and box-ID derivation |

## Design choices
- **Capability link plus identity proof.** The link authorizes *one* redemption; Bob's signature says *who* redeemed. Neither alone is enough.
- **Sealed box instead of an interactive handshake**, because the parties are never online together. No forward secrecy for the redemption itself; it carries no long-term secrets and is single-use.
- **Per-invite mailbox IDs** instead of per-identity inboxes: the mailbox cannot build a contact graph from box IDs.
- **Inviter-clock expiry.** In an offline system there is no trusted time source; the party that enforces the rule is the one holding the state.
- **Canonical JSON** (sorted keys, no whitespace) for signed bodies: readable and testable. A binary format would be the next step for production.
- **In-process mailbox.** Keeps the repo dependency-free and deterministic. A network front end would sit in front of the same interface.

---

# Stage 2 components

| Module | Role |
|---|---|
| `devices.py` | Device keys and statement signing |
| `idlog.py` | Event creation, verification (`verify_log`, `apply_entry`), fork resolution (`resolve`), statement checks (`verify_statement`) |
| `shamir.py` | k-of-n secret sharing over GF(2^521 - 1) |
| `recovery.py` | `Account` lifecycle and the two recovery flows |

Details: [device-recovery.md](device-recovery.md).

## Design choices
- **Pre-rotation (KERI-style) instead of "just rotate the root"**: if the root key is the thing that leaked, any rotation signed by it can be forged by the thief. A key committed to in advance and kept elsewhere is the only thing the thief does not have.
- **`keep[]` allowlist on rotation**: recovery revokes by default, so forgetting a rogue device is impossible; forgetting a legitimate one is annoying but safe.
- **Short-lived device certificates** double as implicit revocation for offline peers.
- **Verification is stateless except for `known_head`**, which keeps clients small and the store untrusted.
- **Shamir over a large prime field** with Python integers: no dependency, simple to audit, adequate for 32-byte secrets.
