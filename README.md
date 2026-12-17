# webroot-mcp

A read-only MCP server for the Webroot (OpenText) **Unity API**. It lets an MSP's AI assistant see its GSM console: customer sites, endpoints, threat history, policies, agent status, DNS and web protection events, and usage for billing.

Every tool is a `GET`. Nothing here can issue agent commands, change policies, add admins, deactivate devices, or touch the shop.

## Tools (25, all `read` tier)

| Area | Tools |
| --- | --- |
| Health | `webroot_health_ping` (no credentials) |
| Console | `webroot_console_get` (also the authenticated connection test), `webroot_statistics_console_get` |
| Sites | `webroot_sites_list`, `webroot_sites_get`, `webroot_sites_lookup`, `webroot_statistics_site_get` |
| Endpoints | `webroot_endpoints_list`, `webroot_endpoints_get`, `webroot_groups_list`, `webroot_groups_list_endpoints` |
| Policies | `webroot_policies_list`, `webroot_policies_list_site` |
| Threats | `webroot_threats_list_site`, `webroot_threats_list_endpoint` |
| Command history | `webroot_commands_list_site`, `webroot_commands_list_endpoint` (history only) |
| Admins (user PII) | `webroot_admins_list`, `webroot_admins_list_site` |
| Web and DNS protection | `webroot_blockedurls_list`, `webroot_dnsp_traffic_summary`, `webroot_dnsp_blocked_list` |
| Agent status (SkyStatus) | `webroot_agent_status_gsm`, `webroot_agent_status_site` |
| Usage | `webroot_usage_sites_report` |

Paths, parameters, enums and limits come from the official OpenAPI definition (v1.0.26287.1). Pagination is passed through: each call makes one request, and the response keeps `PageNr`/`TotalAvailable`/`MoreAvailable` or `ContinuationToken` so the model can ask for the next page.

The admin listing tools return names, emails and phone numbers. Conduit should gate them at the admin floor.

Deliberately not exposed: every write (agent commands, deactivate/reactivate, site suspend/resume/convert, admin and policy changes, DNSP mappings, ecom/shop, notification subscriptions, SecureCloud), and `GET .../webconsoleurl`, which returns a short-lived auto-login console URL.

## Credentials

The Unity API uses the OAuth 2.0 password grant, so the credential is five values:

| Value | Where it comes from | Env var | Gateway header |
| --- | --- | --- | --- |
| Client ID | GSM console (MSP edition) > Settings > API Access > New | `WEBROOT_CLIENT_ID` | `X-Webroot-Client-Id` |
| Client secret | Same screen; shown once | `WEBROOT_CLIENT_SECRET` | `X-Webroot-Client-Secret` |
| Username | Email of the console user the API acts as | `WEBROOT_USERNAME` | `X-Webroot-Username` |
| Password | That user's password | `WEBROOT_PASSWORD` | `X-Webroot-Password` |
| GSM key | The GSM parent keycode | `WEBROOT_GSM_KEY` | `X-Webroot-Gsm-Key` |

This is a real console login, which is a bigger risk than an API key. Create a dedicated API-only console user with the lowest role that works, and limit its site permissions if you do not need every site. The server requests only the `Console.GSM SkyStatus.GSM SkyStatus.Site SkyStatus.Reporting` scopes, never `*`.

Access tokens (about 5 minutes) and rotating refresh tokens are kept in memory only, keyed by a hash of the credential. A rejected refresh token falls back to the password grant. A `401` gets one new token and one retry.

The GSM key is bound to the credential. No tool takes it as an argument, so a model cannot point a call at a different console.

## Running

```bash
npm ci --ignore-scripts
npm run build

# stdio (local)
WEBROOT_CLIENT_ID=... WEBROOT_CLIENT_SECRET=... WEBROOT_USERNAME=... \
WEBROOT_PASSWORD=... WEBROOT_GSM_KEY=... node dist/index.js
```

### Behind the WYRE MCP Gateway (Conduit)

The image runs `MCP_TRANSPORT=http`, `AUTH_MODE=gateway` on port 8080. In gateway mode:

- the credential comes **only** from the five `X-Webroot-*` headers on each request. Env vars are never read, and a request missing any header gets `401`;
- every `/mcp` request needs a valid `X-Gateway-S2S` HMAC. The server will not start without a real `CONDUIT_S2S_SECRET` of at least 32 characters (`openssl rand -hex 32`);
- `X-Conduit-Tool-Tiers` can only narrow the tool set. A present but empty header exposes zero tools.

```bash
docker build --platform linux/amd64 -t webroot-mcp .
CONDUIT_S2S_SECRET=$(openssl rand -hex 32) docker compose up
```

See `.env.example` for every setting.

## Security contract

- Fixed origin `https://unityapi.webrootcloudav.com`. There is no base-URL input, and every built URL is checked for exact origin and path.
- `redirect: "manual"`, and any 3xx is refused, on both the token and API requests.
- Path IDs reject empty values, `.`, `..`, `/`, `\`, encoded separators and control characters, and are percent-encoded.
- Response bodies are bounded at 4 MiB while streaming. Output is redacted (credentials, tokens, bearer/basic/JWT shapes), then truncated in a way that keeps the paging fields.
- Errors keep the HTTP status, the vendor error code and description, and the request id (`requestId` or `x-wrrequestid`).

## Development

```bash
npm test            # vitest, no network
npm run lint        # eslint + destructive-tool warning lint
npm run typecheck
npm run smoke       # spawns dist/index.js over stdio, no network
```

Rate limits are not documented by Webroot. Only the Production environment is targeted.

## Verifying the image

Release images on `ghcr.io/wyre-ai/webroot-mcp` are signed with
[cosign](https://docs.sigstore.dev/cosign/overview/) keyless signing (Sigstore,
GitHub OIDC) by the shared
[release workflow](https://github.com/WYRE-AI/reusable-workflows#verifying-the-image).
Releases published before signing was turned on are not signed.

**cosign v3 or later is required.** Images are signed with cosign v3, which uses
the new Sigstore bundle format; cosign v2 does not find the signature.

Resolve the tag to a digest, then verify the digest:

```bash
IMAGE=ghcr.io/wyre-ai/webroot-mcp
DIGEST=$(docker buildx imagetools inspect "$IMAGE:latest" --format '{{json .Manifest.Digest}}' | tr -d '"')

cosign verify "$IMAGE@$DIGEST" \
  --certificate-identity-regexp '^https://github\.com/WYRE-AI/reusable-workflows/\.github/workflows/mcp-server-release\.yml@.+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository WYRE-AI/webroot-mcp \
  --certificate-github-workflow-ref refs/heads/main \
  --certificate-github-workflow-trigger push
```

Deploy by the `@sha256:...` digest, not a tag. Each release's workflow summary
prints the digest and this command with the values filled in.
