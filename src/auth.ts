import { CredentialError, type WebrootCredentials } from './types.js';

const VISIBLE_ASCII = /^[\x21-\x7e]+$/;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/;
const GSM_KEY = /^[A-Za-z0-9-]{1,64}$/;
const MAX_LENGTH = 1024;

const LABELS: Record<keyof WebrootCredentials, string> = {
  clientId: 'Webroot API client ID',
  clientSecret: 'Webroot API client secret',
  username: 'Webroot console username',
  password: 'Webroot console password',
  gsmKey: 'Webroot GSM key (GSM parent keycode)',
};

/**
 * Validates and trims a credential set before it is used for anything.
 * Every value must be header-safe (no control characters, so nothing can
 * inject header lines or form fields), the client ID must not contain ":"
 * (it is joined with the secret for HTTP Basic auth), and the GSM key is
 * restricted to keycode characters because it becomes a URL path segment.
 * Error messages name the field and never include its value.
 */
export function validateCredentials(raw: WebrootCredentials): WebrootCredentials {
  const creds = {
    clientId: raw.clientId.trim(),
    clientSecret: raw.clientSecret.trim(),
    username: raw.username.trim(),
    password: raw.password.trim(),
    gsmKey: raw.gsmKey.trim(),
  };
  for (const key of Object.keys(LABELS) as Array<keyof WebrootCredentials>) {
    const value = creds[key];
    if (!value) throw new CredentialError(`The ${LABELS[key]} is empty.`);
    if (value.length > MAX_LENGTH) throw new CredentialError(`The ${LABELS[key]} is too long.`);
    if (CONTROL.test(value)) throw new CredentialError(`The ${LABELS[key]} contains invalid characters.`);
  }
  if (!VISIBLE_ASCII.test(creds.clientId) || creds.clientId.includes(':')) {
    throw new CredentialError(`The ${LABELS.clientId} contains invalid characters.`);
  }
  if (!VISIBLE_ASCII.test(creds.clientSecret)) throw new CredentialError(`The ${LABELS.clientSecret} contains invalid characters.`);
  if (!VISIBLE_ASCII.test(creds.username)) throw new CredentialError(`The ${LABELS.username} must be the console user's email address.`);
  if (!GSM_KEY.test(creds.gsmKey)) throw new CredentialError(`The ${LABELS.gsmKey} may contain only letters, digits and dashes.`);
  return creds;
}
