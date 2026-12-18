# Threat model (Stage 1)

## Assets
1. Only intended people can join through an invitation (integrity of who gets accepted).
2. Content of redemptions and receipts.
3. Privacy of who invites whom, from the mailbox.

## Adversaries
| ID | Adversary | Capabilities |
|---|---|---|
| A1 | Malicious mailbox | Drops, duplicates, reorders, injects, stores forever, correlates by IP and timing |
| A2 | Network observer | Sees traffic to the mailbox |
| A3 | Link thief | Gets a copy of the invite link before or after Bob uses it |
| A4 | Replayer | Captures any message and resends it later (including after a restart) |
| A5 | Impersonator | Knows public keys and invite IDs but no secrets |

## Protections
| Goal | Mechanism | Tests |
|---|---|---|
| Expiry | signed `exp`, checked by both sides, inviter's clock decides | `test_expiry.py` |
| Replay | single-use ledger, AAD binding, persisted state | `test_replay.py` |
| Forgery | Ed25519 signatures, redeem secret, identity proof | `test_forgery.py` |
| Hostile mailbox | tolerant polling, no state change on junk | `test_hostile_mailbox.py` |
| Confidentiality | sealed box (ephemeral X25519 + ChaCha20-Poly1305) | `test_identity_seal.py` |
| Link theft after use | single-use | `test_stolen_link_second_user_rejected` |
| Link theft before use | not prevented; mitigated by short lifetime and optional `bind` | `test_bound_invite_rejects_other_identity` |

## Visible to the mailbox (and why)
- Client IP addresses and access timing.
- Per-invite box IDs (random-looking) and blob sizes; roughly when an invite was redeemed and when it was processed.
- That someone polls a set of boxes (they are all the same inviter, by IP).

## Not protected
- **Link theft before first use** by someone who wins the race. `bind` helps only when the invitee's identity is known in advance.
- **Denial of service**: the mailbox can drop messages, or fill a box (cap per box applies).
- **Compromised devices or lost keys** (Stage 2: device certificates, revocation, recovery).
- **Inviter clock manipulation** (an attacker who controls Alice's clock controls expiry).
- **Traffic analysis** beyond the above; no mixing, no padding in this stage.

---

# Stage 2 additions: devices, revocation, recovery

## New adversaries
| ID | Adversary | Capabilities |
|---|---|---|
| A6 | Device thief | Holds one device key |
| A7 | Root thief | Holds the root key (not the next-root key) |
| A8 | Malicious log store | Serves stale, truncated or forked logs; withholds entries |
| A9 | Share holder(s) | Holds fewer than k shares, or colludes below the threshold |

## Protections
| Goal | Mechanism |
|---|---|
| A stolen device cannot manage the account | only the root key can enroll/revoke |
| A lost device stops being accepted | signed `revoke`, plus certificate expiry |
| Root compromise is recoverable | pre-committed next root, `rotate` with `keep[]` |
| Thief cannot win by writing more history | `resolve()` prefers a valid rotation over any longer chain |
| Log tampering, reordering, gaps | hash chain, `seq`, signatures, monotonic `ts` |
| Rollback after a peer saw a revocation | `known_head` check |
| Backup does not expose the key to a few holders | Shamir k-of-n; fewer than k shares yield nothing |

## Not protected in Stage 2
- **Freshness for peers that never saw the revocation.** A malicious store can serve such a peer an older, valid log. Exposure is bounded by certificate lifetime. Closing it needs witnesses or transparency logs.
- **Both root and next-root keys stolen**, or k custodians colluding. The account identity is then lost; there is no higher authority.
- **Race between owner and thief at the moment of compromise.** Rotation wins forks, but peers that only see the thief's chain stay on it until they see the rotation.
- **Device-side security** (how device keys are stored), and **how custodians authenticate the owner** when releasing shares, are out of scope.
- **Metadata:** the log is public to whoever can fetch it (device IDs, labels, timestamps). Do not put personal data in labels.
