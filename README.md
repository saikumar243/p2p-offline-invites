# p2p-offline-invites

![tests](https://github.com/saikumar243/p2p-offline-invites/actions/workflows/ci.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-blue) ![python](https://img.shields.io/badge/python-3.11%2B-blue)

> ⚠️ **Experimental research prototype. Not audited. Do not use to protect anything important.**

Invitations for peers that are **rarely online at the same time**. Alice creates a signed, expiring,
single-use invite; Bob redeems it later through an **untrusted store-and-forward mailbox**; Alice
processes it whenever she comes back online and returns a signed receipt.

Companion project: [p2p-signaling-core](https://github.com/saikumar243/p2p-signaling-core) (private rendezvous and relay fallback).

**Status:** Stage 1 (offline invitations, expiry, replay rejection). Planned: Stage 2 (device
certificates, revocation, recovery from a lost or compromised device). See [roadmap](#roadmap).

## Flow

```mermaid
sequenceDiagram
    participant A as Alice
    participant M as Mailbox (untrusted)
    participant B as Bob
    A-->>B: invite link (QR / in person)
    B->>M: sealed redemption
    A->>M: (later) fetch, verify, mark used
    A->>M: sealed, signed receipt
    B->>M: (later) fetch and verify receipt
```

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate    # Windows: py -m venv .venv ; .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python demo/demo.py     # simulated time: nobody is ever online together
pytest                  # 30 tests: expiry, replay, forgery, hostile mailbox
```

```python
from p2pinvite import Identity, InviteManager, Mailbox, box_id, build_redemption, open_receipt

alice, bob = Identity.generate(), Identity.generate()
mgr, mailbox = InviteManager(alice), Mailbox()

link = mgr.create("contact")                       # share link.encode() out of band
mailbox.put(box_id("req", link.invite_id), build_redemption(link, bob))
mgr.poll(mailbox)                                  # Alice, later
receipt = open_receipt(link, bob, mailbox.get_all(box_id("rcpt", link.invite_id))[0])
```

## Guarantees (and tests)

| Property | How |
|---|---|
| Invites expire | signed `exp`; inviter's own clock decides |
| Replays rejected, even after restart | single-use persisted ledger; blobs bound to their invite |
| Forgery rejected | Ed25519 signatures + redeem secret + invitee identity proof |
| Hostile mailbox tolerated | junk, duplicates, drops cannot cause double acceptance |
| Mailbox learns little | per-invite random box IDs, sealed payloads |

What the mailbox still sees, and what is **not** protected, is in [docs/threat-model.md](docs/threat-model.md).

## Docs

- [Invitation protocol](docs/invite-protocol.md)
- [Threat model](docs/threat-model.md)
- [Architecture](docs/architecture.md)
- [Message flows](docs/message-flows.md)
- [Tradeoffs and limitations](docs/tradeoffs.md)
- [References](docs/references.md)

## Roadmap

- [x] Stage 1: offline invitations, expiry, replay rejection
- [x] Stage 2: device certificates, revocation log, backup and recovery (Shamir), key rotation
- [ ] Optional: network mailbox server, second-channel confirmation code

## License

MIT. See [LICENSE](LICENSE).
