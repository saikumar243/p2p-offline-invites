# Tradeoffs and limitations

- **Bearer link until redeemed.** Anyone holding the link before Bob can try to redeem it. Short lifetimes and `bind` reduce the window; they do not remove it. A second-channel confirmation code would help (future work).
- **Inviter's clock decides expiry.** If Alice is offline longer than the invite lifetime, the invite dies unredeemed. That is deliberate (fail closed) and forces a sensible lifetime; it also means skewed clocks matter (5 minute grace by default).
- **At-most-once, not exactly-once.** If Alice crashes after persisting `used` but before the receipt reaches the mailbox, Bob gets no receipt and must ask for a new invite. Re-sending receipts would reopen replay questions, so it is left out.
- **No forward secrecy for redemption blobs.** They are sealed to Alice's long-term DH key. They contain no long-term secrets and are single-use, but a later compromise of that key reveals past redemptions.
- **Mailbox metadata.** IPs, timing, sizes, and polling patterns remain visible (see threat model). Use Tor or a VPN for network privacy; out of scope.
- **Ledger is a single point of state.** Backing it up and restoring an old copy would reopen used invites. Restoring requires care (Stage 2 covers device recovery).
- **In-process mailbox only.** No network server in this stage.
- **Not audited; custom composition** of standard primitives.
