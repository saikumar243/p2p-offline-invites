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
