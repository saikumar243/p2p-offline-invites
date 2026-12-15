# Invitation protocol (Stage 1)

## Parties and trust
- **Alice** (inviter) has a long-term identity `peer_id = SHA-256(sign_pub || dh_pub)`.
- **Bob** (invitee) has his own identity. He is rarely online at the same time as Alice.
- **Mailbox**: untrusted store-and-forward. May drop, duplicate, reorder, read ciphertext metadata, and inject.
- **Out-of-band channel** (QR code, in person, a trusted chat): carries the invite *link*. It is the trust anchor.

## 1. Creating an invite (Alice, offline-capable)
```
redeem_sk, redeem_pub = Ed25519.generate()
body = { v:1, id: random128, inviter: peer_id, scope, iat, exp, bind?: peer_id, redeem_pub }
sig  = Sign_alice("p2pinvite/v1/invite" || canon(body))
ledger[id] = { scope, iat, exp, bind, redeem_pub, state: open }
link = { alice_bundle(64B), body, sig, redeem_sk }        # shared out of band
```
`exp - iat` must be at most 7 days (policy), default 72 hours.

## 2. Redeeming (Bob)
Bob verifies the link: bundle hashes to `body.inviter`; signature valid; `redeem_sk` matches `redeem_pub`; not expired (with 5 min skew); lifetime within policy. Then:
```
r = { v:1, type:redeem, invite_id, invitee: bob_bundle, ts, nonce }
msg = { r, sig_redeem: Sign_redeem_sk(r), sig_invitee: Sign_bob(r) }
blob = Seal(alice.dh_pub, msg, aad = invite_id)
PUT mailbox[ H("req" || invite_id) ] = blob
```

## 3. Processing (Alice, whenever she comes online)
In order, reject with the given reason code:
| Check | Reason |
|---|---|
| `invite_id` in ledger | `unknown` |
| unseal succeeds (right key, right AAD) and fields well formed | `bad_format` |
| state is not `used` | `replayed` |
| state is not `revoked` | `revoked` |
| `now <= exp + skew` (Alice's own clock) | `expired` |
| `iat - skew <= ts <= min(now, exp) + skew` | `expired` |
| `sig_redeem` verifies under the stored `redeem_pub` | `bad_signature` |
| `sig_invitee` verifies under the bundle in the message | `bad_signature` |
| if bound: `invitee.peer_id == bind` | `wrong_invitee` |

On success she marks the invite `used` and **persists the ledger first**, then creates a receipt
`{type:accept, invite_id, inviter, invitee, scope, ts}` signed by her key, sealed to Bob's `dh_pub`, and puts it in `mailbox[H("rcpt" || invite_id)]`. Bob verifies the signature with the key from the link.

## Why each property holds
| Property | Mechanism |
|---|---|
| **Expiry** | `exp` is signed; both sides check it; the inviter uses its *own* clock, so Bob cannot backdate to extend validity |
| **Replay rejection** | single-use state in a persisted ledger; AAD binds each blob to its invite, so it cannot be moved to another box; the message nonce makes every redemption unique |
| **Survives restarts** | ledger writes are atomic (temp file + rename + fsync) and happen *before* the receipt exists |
| **Forgery** | token signed by Alice; redemption needs the redeem secret and Bob's identity key |
| **Stolen link** | the secret in the link is only useful once; optional `bind` pins the invite to one identity |
| **Mailbox privacy** | box IDs are hashes of a random invite ID, so they are per-invite and unlinkable to identities; payloads are sealed |
| **Bounded storage** | `prune()` removes records that can no longer be accepted |

## Limits (see tradeoffs.md)
The link is a bearer capability until redeemed; the inviter's clock decides expiry; a lost receipt is not re-sent.
