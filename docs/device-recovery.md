# Devices, revocation and recovery (Stage 2)

## Keys
| Key | Held by | Used for |
|---|---|---|
| **Device key** (Ed25519, one per device) | each device | signs everyday statements |
| **Root key** | cold backup, brought out rarely | enrolls and revokes devices |
| **Next-root key** (pre-committed) | stored *separately* from the root | one job: rotate the root after a compromise |

Backups of the root and next-root keys are Shamir-split (k of n, default 3 of 5). Hand the two sets to *different* custodians, otherwise pre-rotation protects nothing.

## Identity log
A hash-chained list of root-signed events served by an untrusted store; peers verify it entirely client-side.

| Event | Signed by | Effect |
|---|---|---|
| `genesis` | root | fixes `root_pub` and `next_commit = H(next_root_pub)` |
| `enroll` | current root | device becomes valid until `not_after` (default 30 days) |
| `revoke` | current root | device rejected from this point on; cannot be re-enrolled |
| `rotate` | **pre-committed next root** | new root; lists `keep[]`; all other devices are revoked; commits to a new next root |

Every entry carries `seq`, `prev` (hash of the previous entry) and `ts` (never goes backwards). Peers reject gaps, reordering, edits, wrong signers, and logs that do not contain a head they already saw (rollback, see below).

## Flows
**Lost or stolen device** (root key not compromised): rebuild root from k shares, check it matches the log, enroll the replacement, revoke the lost device. From then on peers reject the old device.

**Compromised root key**: rebuild the *next-root* key from its shares and publish `rotate` with `keep = [devices you recognise]`. Devices a thief enrolled with the stolen root are not in `keep`, so they die with the rotation. The old root key can sign nothing valid afterwards. Back up the fresh next-root key again.

```mermaid
sequenceDiagram
    participant O as Owner
    participant S as Store (untrusted)
    participant P as Peer
    Note over O: root key stolen, thief enrolls rogue device
    O->>O: combine k next-root shares
    O->>S: rotate(new_root, keep=[phone, laptop])
    P->>S: fetch log copies
    P->>P: verify chains, resolve(): rotation beats the thief's longer chain
    P->>P: rogue device -> revoked; phone, laptop -> valid
```

## Fork rule
The store may serve different histories. `resolve()` verifies every copy and, at the first divergence, prefers the chain whose entry is a valid `rotate`. Any other divergence is reported as a `fork` and not guessed. Only the holder of the pre-committed key can produce a rotation, so the thief cannot win this race by writing more entries.

## Rollback protection
A client remembers the newest `(seq, hash)` it has seen. A log that does not contain that head is rejected, so a malicious store cannot hide a revocation from a peer who already learned about it. A peer that has *never* seen the revocation can still be served a stale log (see tradeoffs).

## Bounding the damage
A stolen device key is accepted only until the next revocation reaches the verifier or `not_after` passes, whichever comes first. Short certificate lifetimes therefore act as implicit revocation for peers that are offline or served stale data.

## Test map
| Claim | Test |
|---|---|
| Lost device recovered and old device rejected | `test_lost_phone_recovery` |
| Wrong/too few shares cannot recover | `test_recovery_with_wrong_or_too_few_shares_fails`, `test_shamir.py` |
| Thief-enrolled devices die on rotation | `test_root_compromise_rotation_revokes_thief_devices` |
| Old root powerless after rotation | `test_old_root_is_powerless_after_rotation` |
| Thief cannot rotate | `test_thief_cannot_rotate_without_the_precommitted_key` |
| Rotation beats a longer thief chain | `test_fork_resolution_rotation_beats_thief_even_if_thief_chain_is_longer` |
| Rollback rejected | `test_rollback_to_hide_a_revocation_is_rejected` |
| Devices cannot enroll or revoke | `test_device_cannot_enroll_or_revoke_others` |
