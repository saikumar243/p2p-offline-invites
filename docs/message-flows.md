# Message flows

## Happy path with nobody online together
```mermaid
sequenceDiagram
    participant A as Alice
    participant M as Mailbox (untrusted)
    participant B as Bob
    Note over A: create invite, store in ledger
    A-->>B: link (out of band: QR / in person)
    Note over A: goes offline
    B->>M: PUT req-box(invite_id): sealed redemption
    Note over B: goes offline
    Note over A: later, comes online
    A->>M: GET req-box(invite_id)
    A->>A: verify, mark used (persist), sign receipt
    A->>M: PUT rcpt-box(invite_id): sealed receipt
    Note over B: later, comes online
    B->>M: GET rcpt-box(invite_id)
    B->>B: verify Alice's signature
```

## Rejections
```mermaid
flowchart TD
    X[redemption blob] --> U{unseal ok + well formed?}
    U -- no --> R1[bad_format]
    U -- yes --> S{state}
    S -- used --> R2[replayed]
    S -- revoked --> R3[revoked]
    S -- open --> E{now <= exp + skew and ts in window?}
    E -- no --> R4[expired]
    E -- yes --> G{both signatures valid?}
    G -- no --> R5[bad_signature]
    G -- yes --> B{bound identity matches?}
    B -- no --> R6[wrong_invitee]
    B -- yes --> OK[mark used, persist, issue receipt]
```

---

# Stage 2 flows

See [device-recovery.md](device-recovery.md) for the lost-device and root-compromise sequences.

```mermaid
flowchart TD
    L[log copies from store] --> V{each chain verifies?}
    V -- no --> D[discard]
    V -- yes --> F{chains diverge?}
    F -- no --> L2[use the longest]
    F -- yes --> R{one has a rotate at the fork point?}
    R -- yes --> W[rotation chain wins]
    R -- no --> E[fork error: do not guess]
```
