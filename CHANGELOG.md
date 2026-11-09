# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Read-only MCP server for the Webroot (OpenText) Unity API with 25 `read`-tier tools covering the GSM console, sites, endpoints, groups, policies, threat history, agent command history, admins, Web Threat Shield blocked URLs, DNS Protection, SkyStatus agent status, and the per-site usage report (WYREAI-517).
- OAuth 2.0 password-grant client with in-memory token cache, rotating refresh tokens, `invalid_grant` fallback, and a single retry on `401`. Only the `Console.GSM`, `SkyStatus.GSM`, `SkyStatus.Site` and `SkyStatus.Reporting` scopes are requested.
- Gateway mode that reads credentials only from the `X-Webroot-Client-Id`, `X-Webroot-Client-Secret`, `X-Webroot-Username`, `X-Webroot-Password` and `X-Webroot-Gsm-Key` headers.
- Fixed-host security contract: exact origin and path check, refused redirects, path-segment validation, a 4 MiB bounded read, credential and token redaction, S2S verification with fail-closed startup, and narrowing through `X-Conduit-Tool-Tiers`.
