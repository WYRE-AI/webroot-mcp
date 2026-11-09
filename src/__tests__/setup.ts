import { afterEach } from 'vitest';
import { resetTokenCache } from '../token.js';

// Never let a developer's real credentials or mode leak into the suite.
for (const key of [
  'WEBROOT_CLIENT_ID',
  'WEBROOT_CLIENT_SECRET',
  'WEBROOT_USERNAME',
  'WEBROOT_PASSWORD',
  'WEBROOT_GSM_KEY',
  'AUTH_MODE',
  'WEBROOT_TOOL_TIERS',
  'CONDUIT_S2S_SECRET',
]) {
  delete process.env[key];
}

// Tokens are cached per credential for the process lifetime; tests must not share them.
afterEach(() => resetTokenCache());
