---
title: "MCP server configuration"
---

Use this page for configuration shared by multiple MCP server runtimes. Start with [Add remote MCP servers](./register-remote.md) or [Add hosted MCP servers](../concepts/mcp-hosting.md) to create a catalog entry. Each setting below describes which runtimes support it.

## Static OAuth

Some remote MCP servers require a pre-registered OAuth application instead of dynamic client registration. Configure the application's client credentials on the remote server's catalog entry. Users connect through a vMCP and authenticate individually with the upstream provider, unless an administrator [preconfigures OAuth](./server-types.md#preconfigured-oauth) for the vMCP's component with one account that everyone uses.

1. Register an OAuth application with the provider. Set its callback URL to `https://<your-obot-host>/oauth/mcp/callback` and record its client ID and, for a confidential client, its client secret.
2. Create or edit the remote catalog entry under **MCP Servers**, enter the remote URL, enable **Static OAuth**, and save.
3. Open **Configure OAuth Credentials**, copy the displayed **OAuth callback URL** into the provider's allowed redirect URLs if it is not already registered, and enter the client ID and any required client secret.
4. Click **Test Credentials** and finish the provider authorization in the window that opens. After Obot reports a successful test, click **Save**.
5. Add the configured server to a vMCP and connect your AI client to that vMCP.

### Credential status and rotation

**Configure OAuth Credentials** shows whether credentials are configured and displays the client ID. The client secret is not returned after it is saved. Public OAuth clients do not require a client secret; confidential clients do.

To rotate the client credentials without interrupting the active application:

1. Open **Configure OAuth Credentials** on the catalog entry.
2. Enter the full replacement client ID and any required client secret, and click **Test Credentials**. The active application and user grants stay usable while you test.
3. After Obot reports a successful test, click **Replace Credentials**.

Replacement requires the same successful exact-value test used for the initial Save. Obot durably claims the submitted proof before any later Save work. It then replaces the saved application, advances its internal application generation, invalidates sibling proofs, and removes local user grants for every matching server and server instance in one database transaction while it holds the cross-process credential lock. Advancing the generation also fences callbacks and refreshes that began before an exact same-value replacement.

An invalid or expired proof leaves the active application and grants unchanged. A successful replacement keeps catalog servers and access rules, but each user must authorize each deployment again. Obot does not revoke grants at the provider.

**Clear Credentials** is a separate, destructive action. Use it only when the entry should become unconfigured: all matching deployments remain present but unavailable, and every user must reconnect after a new tested application is saved.

Obot enables **Save** only for the exact client ID and secret that passed the test, and only until the test's expiration time. Editing either field, closing the dialog, a denied authorization, a failed token exchange, an expired test, or any Save attempt requires a new successful test. The server validates the discovered authorization and token endpoints before opening the provider. Each user still creates a separate OAuth grant for each deployment.

After **Clear Credentials**, users cannot connect to the upstream server until replacement credentials are configured. Remote catalog entries requiring static OAuth are hidden from non-admin users until their credentials are configured. Afterward, the usual access policies still determine who can use them through a vMCP.

### Credential API lifecycle

- Initial configuration uses `POST` on the catalog-entry or workspace credential resource. An existing credential for the same provider is not overwritten. A credential bound to a previous fixed URL, or a legacy credential without a provider binding, may be atomically replaced after the current provider succeeds, with the same local-grant cleanup as rotation. Exact-value proof validation and durable claim happen first; the proof is opaque and is never trimmed. Credential creation failure leaves the active state unchanged and requires a new Test. The saved credential keeps the tested fixed URL and uses a proof-derived safe generation receipt, so both the Obot UI and API clients can reconcile a lost success response without retrying the mutation.
- Replacement uses `PUT` on that same resource. Exact-value proof validation and durable claim happen before cleanup discovery and mutation. Credential replacement, application-generation advancement, sibling-proof invalidation, and local grant cleanup then commit or roll back together while the same cross-process credential lock is held.
- Clear uses `DELETE`. It keeps catalog servers and access rules but removes the shared application and matching local grants.

For static-required catalog entries, provider mutations, application mutations, and token reads and writes share a cross-process catalog-mutation fence, then verify the current catalog entry, server URL, client ID, client secret, and application generation under the entry credential lock. An existing grant cannot continue using an earlier provider, and a callback or refresh that began with an older static application cannot recreate its grant after replacement or clear. If the catalog entry's fixed URL changes, or a legacy saved application has no tested URL or generation binding, the application is reported unconfigured and cannot be used until a new Test and Save replace it. Direct non-catalog dynamic registration, including CIMD, and optional-catalog dynamic registration do not use this static-application fence.

## Caller attribution headers

Remote and containerized MCP servers can receive selected information about the caller authenticated by Obot. This is useful when a backend uses shared credentials but needs to record who performed an action.

For containerized servers, injection works on both Docker and Kubernetes. NPX, UVX, and OpenAPI runtimes do not support this setting.

For entries managed in Obot, edit the catalog entry or server, open **Advanced Configuration**, enable **Inject Obot headers**, turn on the individual headers to share, and save. For Git-managed entries, configure [`injectObotHeaders`](../configuration/mcp-server-gitops.md#caller-attribution-headers) in the catalog file. All selections are optional and disabled by default.

| Header | Value |
| --- | --- |
| `X-Obot-Api-Key-Name` | Name of the Obot API key used for the request. Omitted for unnamed keys and callers without an API key. |
| `X-Obot-Api-Key-Id` | API-key ID within this Obot installation. Omitted for callers without an API key. |
| `X-Obot-User-Id` | Authenticated caller's Obot account ID. For a user's API key, identifies the owning account. For an agent's API key, `agent:<id>`. |
| `X-Obot-User-Name` | Account username, which can change over time. This is not the display name. For an agent, `agent:<id>`. |
| `X-Obot-User-Email` | Email carried by the authenticated account, when available. This does not guarantee that the address is verified. Omitted for agents, which have no email. |
| `X-Obot-IDP-User-Id` | User ID assigned by the authentication provider. Omitted when unavailable or ambiguous across linked identities. |
| `X-Obot-IDP-Groups` | Comma-separated list of stored IdP group IDs, including provider prefixes, sorted and deduplicated. Excludes Obot roles and group display names. Omitted when empty. |

When an [agent acts on behalf of a user](../security/agents-on-behalf-of-users.md#policy), the user headers describe the agent, and each selected one of `X-Obot-User-Id`, `X-Obot-User-Name` and `X-Obot-User-Email` comes with its counterpart for the user: `X-Obot-On-Behalf-Of-User-Id`, `X-Obot-On-Behalf-Of-User-Name` (the user's display name) and `X-Obot-On-Behalf-Of-User-Email`. The counterparts can't be selected on their own, and Obot removes any copy a client sends.

For requests with a user's API key, the user and IdP fields describe the key owner. For requests with an [agent's](../reference/agent-identities.md) API key, the user headers describe the agent: `X-Obot-User-Id` and `X-Obot-User-Name` are `agent:<id>`, and there is no email or IdP user ID. Group memberships reflect Obot's stored provider or SCIM data. They are not a live query to the identity provider. Names, email addresses, and group memberships can disclose internal information, so select only what the destination needs.

For example, the groups header might contain:

```http
X-Obot-IDP-Groups: okta:admins,okta:engineering
```

Group IDs containing commas or quotes use CSV quoting. For example, the two IDs `okta:team,west` and `okta:users` are sent as `"okta:team,west",okta:users`. Backends should use a CSV parser if group IDs can contain these characters.

Obot removes incoming copies of all seven headers and supplies only the selected values. These names are reserved and cannot be configured as static or per-user headers. Unavailable values, values containing invalid HTTP header characters, and values exceeding 512 Unicode characters are omitted. An oversized groups list is omitted in full rather than truncated.

Backends should accept attribution only through trusted Obot gateway traffic. API-key names are mutable and not necessarily unique; use IDs when you need stable attribution.
