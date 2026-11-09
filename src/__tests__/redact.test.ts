import { describe, expect, it } from 'vitest';
import { maxUpstreamBytes } from '../config.js';
import { redactText, redactValue, REDACTED, renderSafe } from '../redact.js';
import { FAKE_ACCESS_TOKEN, FAKE_CREDS } from './helpers.js';

describe('redaction', () => {
  it('removes known secrets, bearer/basic credentials and JWT-shaped tokens', () => {
    expect(redactText(`a ${FAKE_CREDS.password} b`, [FAKE_CREDS.password])).toBe(`a ${REDACTED} b`);
    expect(redactText('Authorization: Bearer abc.def-ghi')).toBe(`Authorization: ${REDACTED}`);
    expect(redactText('Authorization: Basic Y2xpZW50OnNlY3JldA==')).toBe(`Authorization: ${REDACTED}`);
    expect(redactText('tok eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2QT4')).toBe(`tok ${REDACTED}`);
  });

  it('ignores known secrets shorter than 4 characters (would shred normal text)', () => {
    expect(redactText('a b c', ['a'])).toBe('a b c');
  });

  it('redacts string values under credential-named keys', () => {
    expect(
      redactValue({
        access_token: FAKE_ACCESS_TOKEN,
        refresh_token: 'r',
        client_secret: 's',
        Password: 'p',
        authorization: 'Bearer y',
        nested: [{ 'x-webroot-password': 'p2' }],
      }),
    ).toEqual({
      access_token: REDACTED,
      refresh_token: REDACTED,
      client_secret: REDACTED,
      Password: REDACTED,
      authorization: REDACTED,
      nested: [{ 'x-webroot-password': REDACTED }],
    });
  });

  it('keeps Unity API inventory fields (keycodes, IDs, emails are data, not secrets)', () => {
    const body = { SiteId: 's1', AccountKeyCode: 'AAAA-BBBB', LicenseKey: '20A0-F5B2', MachineId: 'M1', UserId: 'u1', Email: 'ops@example.com' };
    expect(JSON.parse(renderSafe(body, 10_000))).toEqual(body);
  });

  it('serializes tool output compactly', () => {
    expect(renderSafe({ Sites: [{ SiteId: 'a' }], TotalCount: 1 }, 10_000)).toBe('{"Sites":[{"SiteId":"a"}],"TotalCount":1}');
  });

  it('caps upstream bodies at 4 MiB by default', () => {
    delete process.env.WEBROOT_MAX_UPSTREAM_BYTES;
    expect(maxUpstreamBytes()).toBe(4 * 1024 * 1024);
  });

  it('redacts before truncating so a secret cannot survive as a prefix', () => {
    const out = renderSafe(`${'x'.repeat(10)}${FAKE_CREDS.password}`, 20, [FAKE_CREDS.password]);
    expect(out).not.toContain(FAKE_CREDS.password.slice(0, 8));
  });
});
