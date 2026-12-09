// Active Directory value handling (pure functions): times, account flags, and the shape of one account row. Every value
// that cannot be read is reported as "unknown" or null, never as a default that sounds like an answer ("not locked",
// "never logged on").
import { redactText } from '../../../shared/src/redact.ts';
import type { AdEntry } from './client.ts';

export type Tri = 'yes' | 'no' | 'unknown';

/** attributes read for an account (a fixed list: nothing else is requested) */
export const ACCOUNT_ATTRS = [
  'sAMAccountName', 'userPrincipalName', 'displayName', 'userAccountControl', 'msDS-User-Account-Control-Computed',
  'lockoutTime', 'badPwdCount', 'badPasswordTime', 'lastLogon', 'lastLogonTimestamp', 'pwdLastSet', 'accountExpires',
  'msDS-UserPasswordExpiryTimeComputed', 'whenCreated', 'whenChanged',
] as const;
/** attributes read for the rows of a search or a member list */
export const LIST_ATTRS = ['sAMAccountName', 'userPrincipalName', 'displayName', 'userAccountControl'] as const;

const UAC_DISABLED = 0x2;
const UAC_DONT_EXPIRE = 0x10000;
const UAC_LOCKOUT = 0x10;
const UAC_PASSWORD_EXPIRED = 0x800000;
const FILETIME_EPOCH_MS = 11_644_473_600_000n;
const MAX_FILETIME = 9_223_372_036_854_775_807n;

/** An attribute value by name, case-insensitive (a directory may return another case than was asked). */
export function first(e: AdEntry, name: string): string | null {
  const k = Object.keys(e.attrs).find((x) => x.toLowerCase() === name.toLowerCase());
  const v = k === undefined ? undefined : e.attrs[k]?.[0];
  return v === undefined || v === '' ? null : v;
}

/** Windows FILETIME (100 ns ticks since 1601) as an ISO time; 0 and the "never" maximum are null; junk is null. */
export function fileTime(v: string | null): string | null {
  if (v === null || !/^\d{1,20}$/.test(v)) return null;
  const t = BigInt(v);
  if (t === 0n || t >= MAX_FILETIME) return null;
  const ms = t / 10_000n - FILETIME_EPOCH_MS;
  if (ms < 0n || ms > 8_640_000_000_000_000n) return null;
  return new Date(Number(ms)).toISOString();
}

/** LDAP GeneralizedTime (20260101120000.0Z) as an ISO time, or null when it is not a real instant. */
export function generalizedTime(v: string | null): string | null {
  if (v === null) return null;
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$/.exec(v);
  if (!m) return null;
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  const t = Date.UTC(y, mo - 1, d, h, mi, s);
  const back = new Date(t);
  if (back.getUTCFullYear() !== y || back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d || h > 23 || mi > 59 || s > 59) return null;
  return back.toISOString();
}

function int(v: string | null): number | null {
  if (v === null || !/^-?\d{1,12}$/.test(v)) return null;
  return Number(v);
}

/** a bit of an integer attribute: unknown when the attribute was not returned or is not a number */
export function flag(v: string | null, bit: number): Tri {
  const n = int(v);
  return n === null ? 'unknown' : (n & bit) !== 0 ? 'yes' : 'no';
}

export interface AccountRow {
  sam: string | null;
  upn: string | null;
  dn: string;
  displayName: string | null;
  enabled: Tri;
  locked: Tri;
  passwordExpired: Tri;
  passwordNeverExpires: Tri;
  mustChangePassword: Tri;
  lockoutTime: string | null;
  badPwdCount: number | null;
  badPasswordTime: string | null;
  lastLogon: string | null;
  lastLogonTimestamp: string | null;
  passwordLastSet: string | null;
  passwordExpiresAt: string | null;
  accountExpires: string | null;
  created: string | null;
  changed: string | null;
}

/**
 * One account as one controller reports it. "enabled" comes from userAccountControl bit 2; "locked" and "passwordExpired"
 * only from the computed attribute msDS-User-Account-Control-Computed (lockoutTime alone does not say: it stays set after
 * the lockout window passed). A value the controller did not return is "unknown".
 */
export function accountRow(e: AdEntry): AccountRow {
  const uac = first(e, 'userAccountControl');
  const computed = first(e, 'msDS-User-Account-Control-Computed');
  const pwdLastSet = first(e, 'pwdLastSet');
  return {
    sam: first(e, 'sAMAccountName'),
    upn: first(e, 'userPrincipalName'),
    dn: e.dn,
    displayName: first(e, 'displayName'),
    enabled: uac === null ? 'unknown' : flag(uac, UAC_DISABLED) === 'yes' ? 'no' : flag(uac, UAC_DISABLED) === 'no' ? 'yes' : 'unknown',
    locked: flag(computed, UAC_LOCKOUT),
    passwordExpired: flag(computed, UAC_PASSWORD_EXPIRED),
    passwordNeverExpires: flag(uac, UAC_DONT_EXPIRE),
    // pwdLastSet 0 means "must change at the next logon"
    mustChangePassword: pwdLastSet === '0' ? 'yes' : fileTime(pwdLastSet) !== null ? 'no' : 'unknown',
    lockoutTime: fileTime(first(e, 'lockoutTime')),
    badPwdCount: int(first(e, 'badPwdCount')),
    badPasswordTime: fileTime(first(e, 'badPasswordTime')),
    lastLogon: fileTime(first(e, 'lastLogon')),
    lastLogonTimestamp: fileTime(first(e, 'lastLogonTimestamp')),
    passwordLastSet: fileTime(pwdLastSet),
    passwordExpiresAt: fileTime(first(e, 'msDS-UserPasswordExpiryTimeComputed')),
    accountExpires: fileTime(first(e, 'accountExpires')),
    created: generalizedTime(first(e, 'whenCreated')),
    changed: generalizedTime(first(e, 'whenChanged')),
  };
}

/** The row of a search or member list: identity and whether the account is enabled. */
export function listRow(e: AdEntry): { sam: string | null; upn: string | null; dn: string; displayName: string | null; enabled: Tri } {
  const uac = first(e, 'userAccountControl');
  const f = flag(uac, UAC_DISABLED);
  return { sam: first(e, 'sAMAccountName'), upn: first(e, 'userPrincipalName'), dn: e.dn, displayName: first(e, 'displayName'), enabled: f === 'unknown' ? 'unknown' : f === 'yes' ? 'no' : 'yes' };
}

/** Free text from the directory: masked, cut, and put in its own field so a consumer can treat it as data. */
export function sourceText(value: string | null, maxBytes: number): { text: string } | null {
  if (value === null) return null;
  return { text: redactText(value, maxBytes).text };
}

/** Agreement of one value across controllers: the value when all agree, "differs" otherwise. */
export function agree<T>(values: T[]): T | 'differs' {
  const [a, ...rest] = values;
  return rest.every((v) => v === a) ? (a as T) : 'differs';
}

/** the latest of several ISO times (null when none) */
export function latest(times: Array<string | null>): string | null {
  const ok = times.filter((t): t is string => t !== null);
  return ok.length ? ok.reduce((a, b) => (Date.parse(a) >= Date.parse(b) ? a : b)) : null;
}
