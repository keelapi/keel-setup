# Managed MCP preparation

Use this when the customer wants an agent's MCP tool calls to go through Keel. It is preparation:
a passing text-model proof says nothing about an MCP call, and nothing here grants authority. The
customer sets the rules. Keel enforces them on calls dispatched through the managed `:call` route.
The published guide is https://docs.keelapi.com/integrations/mcp-ingress; if it and this page
disagree, stop and report the difference.

## What has to be true before a call can run

Each step belongs to the person named. Report the state of each one. Do not skip ahead.

| Step | Who | Where |
|---|---|---|
| The project's plan covers the tools. Starter covers payment tools only. | Human | Plan settings |
| The upstream server is registered. HTTPS, no credentials in the URL, no private address. | Human with write access | **System**, then **MCP Servers**, **Register server** |
| The server has a connector identity. | Keel | The human asks Keel; no dashboard or API control sets it |
| The server's tools are verified. | Human | The server's **Overview**, **Verify tools** |
| Active policies cover the tools. | Human | Draft with the `keel-policy` skill |
| The agent has its own client key, bound to its agent identity. | Human with an Admin key | See *Keys* |

Two states are easy to misread:

- **Ready** in the server list covers sign-in and whether the server is turned on. A new server can
  read Ready while it has no connector identity. Look at **Connector identity** on its Overview.
- `mcp.connector_identity_unmanaged` is a setup hold. Approving a request, describing a tool or
  choosing **Send to review** does not release it.

Right now Keel gives an identity only to connectors it recognizes. A custom server can be
registered but cannot take calls through Keel yet. Record its tools as `unresolved`, not as a setup
error to work around. A tool that runs at a disconnected site is a separate case: see
[offline enforcement](offline-enforcement.md).

Changing a server's URL, transport or auth mode clears its identity and its verified tools.

## Keys

The agent needs a client key bound to its own agent identity. The ordinary Runtime key from the
text proof has no agent and cannot make these calls. The human creates the agent identity, then its
key, with an Admin key that stays outside the agent's environment. The steps are at
https://docs.keelapi.com/authentication#create-a-managed-mcp-execution-key.

The raw key is shown once. The human places it in the MCP client's own secret configuration. It
never enters this conversation, a file you write, or a command line. Upstream server credentials
stay in Keel, never with the agent.

## Connecting the client

`keel-mcp-ingress` is a stdio MCP server that forwards each tool call to Keel. Install the released
version in a new virtual environment of its own (Python 3.11 or newer), in a folder that does not exist
yet and is outside the application's code. Files in the application folder, or in an environment
already there, could otherwise run during the install:

```text
python3 -I -m venv ~/keel-mcp-ingress
~/keel-mcp-ingress/bin/python -I -m pip install keel-mcp-ingress==0.1.1
```

Write the client entry with a placeholder and have the human replace it:

```json
{
  "mcpServers": {
    "keel": {
      "command": "/absolute/path/to/keel-mcp-ingress/bin/keel-mcp",
      "env": {
        "KEEL_BASE_URL": "https://api.keelapi.com",
        "KEEL_API_KEY": "HUMAN_ENTERS_AGENT_BOUND_CLIENT_KEY",
        "KEEL_PROJECT_ID": "PROJECT_ID"
      }
    }
  }
}
```

This is the connection path to use. Do not configure a hosted Keel MCP address unless the published
guide says one is available.

Then look for ways around it. If the same client still lists the upstream server directly, or the
agent holds that server's credential, those calls do not pass through Keel. Report each one as
`unresolved` and propose removing it; the human decides.

## How calls behave

- `tools/list` shows only verified tools. An empty list usually means no server has an identity and
  verified tools yet. Listing a tool grants nothing.
- Each call carries the tool's `arguments` and an `idempotency_key`. Keep both the same for one
  intended action, including after a lost response. A new key is a new request.
- Allow: Keel sends the call once. Deny, throttle and unapproved review: nothing is sent.
- Review: a person approves the returned Permit in Keel. Then repeat the same tool, arguments and
  key. Approval alone sends nothing, and changed arguments need a new approval.
- Unknown outcome: check the original key and the downstream system. Never retry with a new key.
- Tools Keel has no description for are denied until the human describes them or sets unknown tools
  to **Send to review**.

If the project has given the agent a call budget, the budget can also refuse a call.

## Handoff

State each row of the table as done, waiting (and on whom), or unresolved. A successful tool result
is not signed proof that anything changed downstream. Call a tool `governed_routed` only with
runtime evidence for that tool on that server; one working tool does not cover the others.
