# How MCP clients sign in

What each Anthropic, OpenAI and Google app needs from this library, and where a custom server can't be
used at all. Checked on 2026-12-27 against version 0.1.0 (unreleased).

**No client has completed a full Google sign-in with this library yet.** Each fact has one of these labels:

- **Confirmed**: in the vendor's documentation or source code, or seen in a local run.
- **Reported**: from a forum post or another third party.
- **Assumed**: our inference. It needs a real sign-in.

## Where a custom server can be used

"Ready" means the library accepts the client's published registration details and callback.

### Anthropic

| App | Custom server? | Library | Label |
| --- | --- | --- | --- |
| claude.ai | Yes. Free accounts can add one. On Team and Enterprise, an owner adds it. | Ready | [Confirmed][claude-add] |
| Claude desktop app, Cowork | Yes, through the same connector | Ready | [Confirmed][claude-auth] |
| Claude mobile app | Yes, once connected on the web or desktop | Ready | [Confirmed][claude-start] |
| Claude Code on a computer | Yes | Ready | Confirmed: local run, 2.1.358 |
| Claude Code cloud sessions | Yes, through the claude.ai connector. There is no separate sign-in. | Ready | [Confirmed][claude-code] |

### OpenAI

| App | Custom server? | Library | Label |
| --- | --- | --- | --- |
| ChatGPT on the web | Yes, on Business, Enterprise and Edu | **Gap 1** | [Confirmed][openai-help] |
| ChatGPT on the web, Plus and Pro | Unclear: the help page doesn't list them, and reports conflict | **Gap 1** | Reported |
| ChatGPT mobile app | Can't connect one ("No - web only"). Using one connected on the web is unclear. | **Gap 1** | [Confirmed][openai-help] |
| ChatGPT desktop app | Not documented | **Gap 1** | Assumed |
| Codex CLI | Yes | Ready | Confirmed: local run, 0.180.0 |
| Codex IDE extension and app | Yes, with the CLI's sign-in code | Ready | Assumed |
| Codex cloud | Not documented | Unknown | Assumed |

### Google

| App | Custom server? | Library | Label |
| --- | --- | --- | --- |
| Gemini at gemini.google.com | Yes: personal accounts only, 18 or over, in the US, in English, with History on | **Gap 2** | [Confirmed][gemini-help] |
| Gemini app on Android and iPhone | Unclear: Google says yes, once connected at gemini.google.com, but [advocu's guide][advocu-gemini] says connectors don't appear in the iPhone app | **Gap 2** | Sources conflict |
| Gemini app for macOS | Unclear: Google lists only the mobile app and gemini.google.com, but [advocu's guide][advocu-gemini] says it works once connected on the web | **Gap 2** | Sources conflict |
| Gemini with a work or school account | No | n/a | [Confirmed][gemini-help] |
| Antigravity desktop app (2.x) and IDE | Yes | Ready | [Confirmed][agy-mcp] |
| `agy` CLI (1.x) | Yes | Ready | [Confirmed][agy-mcp] |
| Antigravity on the web (Remote Agents) | Only supported Marketplace plugins are documented. Servers set up on a computer aren't carried over. | Callback allowed | [Confirmed][agy-remote] |
| Antigravity mobile app | MCP servers can't be edited there. Remote Control of a paired computer should reach that computer's servers. | n/a | [Confirmed][agy-mobile]; Remote Control is Assumed |
| Gemini CLI | Yes, but only for Gemini Code Assist Standard and Enterprise, or paid API keys. Personal plans moved to `agy`. | Ready | [Confirmed][gemini-cli] |

Gemini Enterprise is out of scope. It has its own callback and administrator setup.

## How each client signs in

CIMD means the client identifies itself with a metadata URL. DCR means it registers with the server first.
All of them use PKCE with S256.

| Client | Registration | Callback | Label |
| --- | --- | --- | --- |
| claude.ai, desktop, mobile, Cowork | CIMD, else DCR | `https://claude.ai/api/mcp/auth_callback` | [Confirmed][claude-auth] |
| Claude Code | CIMD, else DCR | `http://localhost:<port>/callback` | Confirmed: local run |
| ChatGPT | CIMD preferred; the person adding the server can choose DCR | `https://chatgpt.com/connector/oauth/<id>`, or `https://chatgpt.com/connector_platform_oauth_redirect` when the server supports `iss` | [Confirmed][openai-auth] |
| Codex CLI | CIMD, else DCR | `http://127.0.0.1:<port>/callback/<id>`, without `<id>` when the server supports `iss` | Confirmed: local run and [source][codex-src] |
| Antigravity app, IDE and `agy` | CIMD, else DCR | `https://antigravity.google/oauth-callback` | [Confirmed][agy-build] |
| Antigravity Remote Agents | DCR or a pre-registered client, never CIMD | `https://antigravity.google.com/oauth/callback` | [Confirmed][agy-build] |
| Gemini app | DCR, or a client ID and secret typed in. DCR is required even when the server supports CIMD. | `https://oauth-redirect.googleusercontent.com/r/<id>` | [Confirmed][google-oauth]; the `<id>` format is [Reported][gemini-forum-2] |
| Gemini CLI | DCR as a public client | `http://localhost:<port>/oauth/callback` | [Confirmed][gemini-cli-src] |

`iss` is the issuer parameter from RFC 9207. This library doesn't advertise or return it.

Claude Code, Codex, Gemini CLI, ChatGPT and local Antigravity also send the `resource` parameter.

## Gaps in the library

### 1. ChatGPT's metadata is refused

Confirmed by running ChatGPT's published metadata through the library: `/authorize` answers 400.

- [ChatGPT's metadata][chatgpt-cimd] sets `token_endpoint_auth_method` to `private_key_jwt`, and lists `none` and
  `private_key_jwt` in `token_endpoint_auth_methods_supported`.
- The library reads only the first field and accepts only `none`.
- OpenAI says servers that read the second field should accept any method both sides support. Doing that would
  still treat ChatGPT as a public client.
- Workaround (assumed): choose DCR when adding the server.

### 2. Gemini's callback is refused

Confirmed by a registration request with a callback of that form: `/register` answers 400.

- Google asks servers to allow `https://oauth-redirect.googleusercontent.com/r/*`. That is a relay shared by many
  apps, and the [security rules](../.agents/rules/mcp-oauth.md) don't allow one as a default.
- Workaround: when adding the server in Gemini, open **Additional settings**, copy the callback URL and add it to
  `ALLOWED_REDIRECT_URIS` before connecting ([Reported][advocu-gemini], from this library's predecessor).

### 3. Smaller risks

| Risk | Label |
| --- | --- |
| Google asks servers not to change the refresh token on each refresh. The library changes it for public clients, as OAuth 2.1 requires, and Gemini might not keep the new one. | [Confirmed][google-oauth] request; effect Assumed |
| OpenAI says ChatGPT may lose access if `offline_access` isn't listed in `scopes_supported`. The library lists no scopes, but always issues a refresh token. | [Confirmed][openai-help] advice; effect Assumed |
| `agy` falls back to a callback on `[::1]` on computers without IPv4 loopback. The library allows only `localhost` and `127.0.0.1`. It's unclear when `agy` uses a local callback for MCP servers. | [Confirmed][agy-log] fallback; effect Assumed |

## Problems reported with Google's apps

- **Gemini never asks for a token.** Several developers see Gemini register and receive the sign-in code, then stop
  ([August][gemini-forum-1], [October][gemini-forum-2]). One traced it to their own consent page: its `form-action`
  policy blocked a second redirect inside Google's relay. This library's consent page doesn't set `form-action`, so
  that cause shouldn't apply. Another failure in the same thread happens after the token is issued. Both threads
  closed without a fix from Google.
- **`agy` registered and never opened the sign-in page** in 1.4.5 and 1.5.3. The reporter says
  [1.5.9 works][agy-forum].
- **Antigravity 2.26.0 hung at startup** [after a rejected token][agy-forum-2].

## To check with real sign-ins

For each client: connect, call a tool, wait for the access token to expire after an hour, and call it again.

1. claude.ai, then the same connector in the desktop and mobile apps and a Claude Code cloud session.
2. Claude Code and Codex CLI, then the Codex IDE extension and app.
3. ChatGPT with CIMD and with DCR. Record the plan, and whether the server then appears in the desktop and mobile
   apps and in Codex.
4. `agy` and the Antigravity desktop app. Record the callback each one sends.
5. Antigravity mobile through Remote Control, and whether Antigravity on the web offers any way to add the server.
6. Gemini at gemini.google.com with a personal account, then the Android, iPhone and macOS apps. Record the callback, the
   token authentication method it registers, and whether it keeps a changed refresh token.
7. Gemini CLI, if a Code Assist license or paid API key is available.

[advocu-gemini]: https://github.com/lukwam/advocu/blob/main/docs/how-to/mcp/gemini.md
[agy-build]: https://antigravity.google/docs/build-mcp-servers
[agy-forum]: https://discuss.ai.google.dev/t/antigravity-never-opens-the-oauth-sign-in-page-for-a-remote-mcp-server-registers-a-client-then-stops/199086
[agy-forum-2]: https://discuss.ai.google.dev/t/mcp-remote-streamable-http-oauth-token-binding-broken-in-v2-26-0-hangs-indefinitely-on-startup/194956
[agy-log]: https://github.com/google-antigravity/antigravity-cli/blob/d7c413c/CHANGELOG.md
[agy-mcp]: https://antigravity.google/docs/mcp
[agy-mobile]: https://antigravity.google/docs/mobile/overview
[agy-remote]: https://antigravity.google/docs/remote-agents
[chatgpt-cimd]: https://chatgpt.com/oauth/client.json
[claude-add]: https://claude.com/docs/connectors/custom/add-unlisted
[claude-auth]: https://claude.com/docs/connectors/building/authentication
[claude-code]: https://code.claude.com/docs/en/mcp
[claude-start]: https://claude.com/docs/connectors/getting-started
[codex-src]: https://github.com/openai/codex/blob/fbcfc5c/codex-rs/rmcp-client/src/oauth_client_registration.rs
[gemini-cli]: https://github.com/google-gemini/gemini-cli/blob/6506765/README.md
[gemini-cli-src]: https://github.com/google-gemini/gemini-cli/blob/6506765/packages/core/src/mcp/oauth-provider.ts
[gemini-forum-1]: https://discuss.ai.google.dev/t/gemini-spark-custom-mcp-oauth-stops-after-302-callback-and-never-calls-token/177327
[gemini-forum-2]: https://discuss.ai.google.dev/t/gemini-app-spark-custom-apps-mcp-oauth-never-exchanges-the-code-cannot-complete-request-on-oauth-redirect-googleusercontent-com/186405
[gemini-help]: https://support.google.com/gemini/answer/17209137
[google-oauth]: https://developers.google.com/connected-apps/mcp/oauth
[openai-auth]: https://developers.openai.com/apps-sdk/build/auth
[openai-help]: https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt
