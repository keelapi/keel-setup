# Offline enforcement preparation

Use this when an agent must keep working at a site that loses its connection to Keel. An enforcer at
the site applies the organization's rules to one agent's tool calls, under a lease Keel signs for a
fixed number of calls and a fixed time. The enforcer's signed journal comes back to Keel when the
link returns.

This is preparation only. It issues no lease and enrols nothing.

## Availability comes first

Offline enforcement is by invitation and off by default. Before preparing anything, have the human
check two places:

1. https://docs.keelapi.com/offline-enforcement/overview, for what is available today.
2. **Budgets** in their dashboard, for an **Offline enforcement** section set to **On**.

If either says it is not available for this project, stop here, say so, and record the site as
`unresolved`. Do not write enforcer configuration for a project that cannot use it, and do not look
for another source for the enforcer program: Keel supplies it to invited projects.

## Is it a fit?

It fits when a bounded number of non-financial tool calls, under rules fixed before the link drops,
is acceptable. Tell the human plainly when it does not:

- **Money.** Tools that pay, refund or transfer are never offered offline.
- **Approvals.** A call that needs a person's approval is refused until the link is back.
- **Instant revocation.** While the link is down a revocation cannot reach the site. The lease can
  keep allowing calls until it expires: 8 hours by default, 24 at most.
- **Shared budgets.** While a lease is open, online use of that agent's budget slice is refused.
- **Calls outside the enforcer.** It governs only calls that pass through it.

In file mode, unused calls are charged when the lease closes, and someone who controls the machine
can restore old state and reuse calls. Say this before the human chooses a lease size.

## What to prepare

1. **One agent for the site**, with its own budget slice and a call limit on both the slice and the
   budget above it. It has no helper agents. One enforcer serves one agent.
2. **The tools.** Record each tool's MCP address (Streamable HTTP), input schema and owner. If Keel
   never connects to the tool, a human administrator can register it as a *site tool*: tools only
   the site's receiver calls. A site tool needs no Keel-assigned identity; its connector is
   `custom_mcp`. Under dual control a second person approves the registration.
3. **Schemas the enforcer can check.** The top level is an `object`, every object sets
   `additionalProperties` to `false`, and types are `object`, `array`, `integer` or `string`.
   Another shape is refused with `schema_outside_offline_subset`.
4. **The policy.** Use the `keel-policy` skill and its *Rules for a site that goes offline* section.
   Offline rules differ from online ones in ways that change the draft.
5. **The network path.** Each tool must accept calls from its receiver alone. Look for direct routes
   and report each as `unresolved`.
6. **Test data.** Use synthetic or approved non-sensitive arguments. The journal keeps each call's
   arguments.

## What the human does

Follow https://docs.keelapi.com/offline-enforcement/installing-an-enforcer in order:

1. Make separate enforcer and receiver keys on the site machine. Private keys stay there; only the
   printed public keys are used to enrol. The agent's own key is a third key.
2. Enrol the enforcer under **Budgets**, **Offline enforcement**.
3. Write both configurations, prepare the state folders, and start the receiver and the enforcer.
4. Run **Check** under **How your rules apply offline** and read every row. If no tool is offered, no
   lease will be issued.
5. Issue a lease sized for what the site is likely to use before it next reconnects.

You may help fill in non-secret configuration values and explain a refused row. Enrolling, issuing,
renewing, revoking and closing are human decisions.

| Row in the check | What it means |
|---|---|
| `not_marked_offline_in_policy` | No active policy lists the tool in its `offline` block. |
| `not_classified_non_financial` | The entry lacks `"classification": "non_financial"`. |
| `connector_mismatch` | The entry's connector differs from the registered one. |
| `money_moving_tool` | Never offered offline, whatever a policy lists. |
| `tool_contract_not_verified` | Verify the server's tools first. |
| `tool_name_ambiguous` | Two live servers offer the same tool name. |
| `condition_outside_offline_subset` | The rule became a refusal of every call at the site. |

## Handoff

Separate what was prepared from what was observed. A journal shows what the site's enforcer signed.
It does not show that the site was honest or that a call had its effect. A dropped and restored link
on synthetic calls is a test of that setup only.
