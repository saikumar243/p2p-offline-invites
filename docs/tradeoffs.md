# Tradeoffs and limitations

- **Bearer link until redeemed.** Anyone holding the link before Bob can try to redeem it. Short lifetimes and `bind` reduce the window; they do not remove it. A second-channel confirmation code would help (future work).
- **Inviter's clock decides expiry.** If Alice is offline longer than the invite lifetime, the invite dies unredeemed. That is deliberate (fail closed) and forces a sensible lifetime; it also means skewed clocks matter (5 minute grace by default).
- **At-most-once, not exactly-once.** If Alice crashes after persisting `used` but before the receipt reaches the mailbox, Bob gets no receipt and must ask for a new invite. Re-sending receipts would reopen replay questions, so it is left out.
- **No forward secrecy for redemption blobs.** They are sealed to Alice's long-term DH key. They contain no long-term secrets and are single-use, but a later compromise of that key reveals past redemptions.
- **Mailbox metadata.** IPs, timing, sizes, and polling patterns remain visible (see threat model). Use Tor or a VPN for network privacy; out of scope.
- **Ledger is a single point of state.** Backing it up and restoring an old copy would reopen used invites. Restoring requires care (Stage 2 covers device recovery).
- **In-process mailbox only.** No network server in this stage.
- **Not audited; custom composition** of standard primitives.

---

# Stage 2 tradeoffs and limitations

- **Freshness is the hard part.** Revocation only helps if the verifier sees it. We bound exposure (certificate expiry, rollback detection) but cannot force a stale peer to update.
- **Pre-rotation needs discipline.** The next-root key must live somewhere other than the root key, and must be re-backed-up after every rotation. If users store both together, the design degrades to a single key.
- **Shamir shares carry no integrity.** A wrong or tampered share silently produces a wrong key. We catch it by comparing against the log (`wrong_shares`), but cannot tell *which* share was bad. Verifiable secret sharing (Feldman/Pedersen) would fix that at the cost of complexity.
- **Fork resolution favors rotation.** Correct for the compromise story, but any other conflict is surfaced as an error for a human to resolve, not guessed.
- **The log is linear and single-writer.** No concurrent edits from multiple roots; multi-admin accounts need a different design (see group signaling).
- **Revocation is permanent.** A revoked device key can never return; the owner enrolls a new key.
- **Stage 1 and Stage 2 are not yet wired together.** Invites are still signed by a plain identity key. Making invites chain to the account (a device signs, peers check the log) is the natural next step.
