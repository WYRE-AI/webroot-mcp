# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- Bump vite to 7.3.8 (via lockfile refresh) to fix CVE-2026-140097 / GHSA-p4f5-76q4-ffq7 in the dev server (WYREAI-2194).

### Fixed

- JWT redaction is now a single linear scan instead of the `eyJ...\....\...` regex, which was quadratic on text such as `-eyJ-eyJ...` (a 1 MB value took over a minute; 4 MB now takes about 8 ms). JWTs glued to preceding text or to each other are now fully redacted.
- Oversized list pages are redacted once and then measured, instead of re-redacted on every binary-search step. The item array is now written after the paging fields.
- A list page whose first item alone exceeds the response cap now returns that item cut, as marked text, in `truncated_item` (paging fields kept) instead of an empty page.
- The HTTP transport answers `400` to a request target that `new URL()` cannot parse (for example `//h:99999/`) instead of leaving an unhandled rejection and no response.

### Added

- Read-only MCP server for the Webroot (OpenText) Unity API with 25 `read`-tier tools covering the GSM console, sites, endpoints, groups, policies, threat history, agent command history, admins, Web Threat Shield blocked URLs, DNS Protection, SkyStatus agent status, and the per-site usage report (WYREAI-517).
- OAuth 2.0 password-grant client with in-memory token cache, rotating refresh tokens, `invalid_grant` fallback, and a single retry on `401`. Only the `Console.GSM`, `SkyStatus.GSM`, `SkyStatus.Site` and `SkyStatus.Reporting` scopes are requested.
- Gateway mode that reads credentials only from the `X-Webroot-Client-Id`, `X-Webroot-Client-Secret`, `X-Webroot-Username`, `X-Webroot-Password` and `X-Webroot-Gsm-Key` headers.
- Fixed-host security contract: exact origin and path check, refused redirects, path-segment validation, a 4 MiB bounded read, credential and token redaction, S2S verification with fail-closed startup, and narrowing through `X-Conduit-Tool-Tiers`.

### Changed

- Release images are now signed with cosign keyless signing (Sigstore, GitHub OIDC), by digest. The release workflow pin moves to `WYRE-AI/reusable-workflows@4c8ca03`, and the caller grants `actions: read` where it was missing. See "Verifying the image" in the README.

