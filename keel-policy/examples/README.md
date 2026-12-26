# Examples

These are illustrations of the JSON shape, not a menu of protections.

| Example | Plan | Review mechanism |
|---|---|---|
| `stripe-refund-approval.json` | Production | `require_attestation` by the project owner |
| `stripe-refund-approval-enterprise.json` | Enterprise | typed `approval_requirement` for the `admin` organization role |
| `stripe-refund-owner-okta-level.json` | Production | `require_attestation` by the project owner, who must sign in through Okta at level `phrh` |

In `stripe-refund-owner-okta-level.json` the `identity_source_id` and `identity_source_issuer` are
placeholders. They stand for the user's own Keel identity source and must come from the user; never
copy or guess them.

The two amount-based refund examples pair every fallible `amount_usd_micros.value` comparison with
`amount_usd_micros.state == "present"` and route unavailable amounts to review. A non-USD or
unpriced refund therefore cannot miss both amount rules and be denied without anyone being asked.

Every example ends with an `allow` for exactly what its approval rules match. An approval rule grants
nothing: Keel denies an action that no `allow` matches, and then no approval is requested. The
`allow` does not skip the approval.

**Every restriction in every example here was explicitly requested by the user in that
scenario.** The thresholds, denies, approver roles and timeouts are that user's policy
decisions — none of them are schema defaults, and none of them carry over.

Copying a restriction from an example into a policy whose user did not ask for it is invention,
and it is the specific failure the skill is written to prevent. See `../SKILL.md` — *The five
invariants*.
