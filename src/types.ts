/**
 * One Webroot GSM console credential. The upstream host is fixed, so these
 * five values are the whole credential: the Unity API client (client_id and
 * client_secret from GSM Settings > API Access), the console user it acts as
 * (username and password, used for the OAuth2 password grant), and the GSM
 * parent keycode every console call is scoped to.
 */
export interface WebrootCredentials {
  clientId: string;
  clientSecret: string;
  username: string;
  password: string;
  gsmKey: string;
}

/** Caller-supplied arguments failed validation. Never reaches Webroot. */
export class ArgumentError extends Error {}

/** Credentials are missing or malformed. Messages name the field, never its value. */
export class CredentialError extends Error {}

/** Any non-2xx, redirect, oversized, malformed, or unreachable upstream response (token endpoint included). */
export class WebrootApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly requestId?: string,
    /** The OAuth/vendor error code, e.g. invalid_grant or insufficient_scope. */
    readonly code?: string,
  ) {
    super(message);
  }
}
