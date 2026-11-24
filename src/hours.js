/**
 * §8.4 — Time Windows.
 *
 * AllowedHours, in the template certificate, is the outer limit and changes
 * only by re-certification. Hours, in the dynamic policy, narrows it under the
 * dual signature. Each is an array of window strings read in a named IANA time
 * zone (AllowedHoursZone, HoursZone). Absent, neither imposes anything.
 *
 *   window = days SP start "-" end        e.g. "MO,TU,WE,TH,FR 08:00-18:00"
 *   days   = weekday *("," weekday)       RFC 5545 §3.3.10, uppercase only
 *   start  = time-hour ":" time-minute    RFC 3339 §5.6
 *   end    = time-hour ":" time-minute
 *
 * A window covers, on each day it lists, start inclusive to end exclusive. An
 * end earlier than its start runs past midnight; the day listed is the day the
 * window starts. An end equal to its start is the whole day from that time.
 *
 * The local time is the wall-clock time the platform's time zone database
 * gives for the instant (Intl.DateTimeFormat), so daylight saving is the
 * database's, not this file's.
 */

import { DenyError } from './errors.js';

/** RFC 5545 §3.3.10 weekday codes, Monday first; the index is the day number used here. */
export const WEEKDAYS = Object.freeze(['MO', 'TU', 'WE', 'TH', 'FR', 'SA', 'SU']);
/** §8.4 — at least one window, and no more than 32. */
export const MAX_WINDOWS = 32;

const DAY = '(?:MO|TU|WE|TH|FR|SA|SU)';
const TIME = '([01][0-9]|2[0-3]):([0-5][0-9])';
const WINDOW = new RegExp(`^(${DAY}(?:,${DAY})*) ${TIME}-${TIME}$`);
/** The same grammar with ABNF's case-insensitivity, to say why a window failed. */
const WINDOW_ANY_CASE = new RegExp(WINDOW.source, 'i');

/**
 * An IANA name, not an offset: letters first, then the characters the
 * database uses. "+05:00" and "-0500" never match; "Etc/GMT+7" is a database
 * name and does.
 */
const ZONE_NAME = /^[A-Za-z][A-Za-z0-9_+-]{0,63}(?:\/[A-Za-z0-9_+-]{1,64}){0,3}$/;

/** Parse one window string, or refuse it. The string is never echoed. */
export function parseWindow(value, field = 'hours') {
  if (typeof value !== 'string') {
    throw new DenyError('ERR_HOURS_INVALID', `${field}: a window is a string`);
  }
  const m = WINDOW.exec(value);
  if (!m) {
    throw new DenyError('ERR_HOURS_INVALID', WINDOW_ANY_CASE.test(value)
      ? `${field}: a weekday in a window is uppercase (§8.4)`
      : `${field}: a window is "DAYS HH:MM-HH:MM" (§8.4)`);
  }
  const days = m[1].split(',').map((d) => WEEKDAYS.indexOf(d));
  if (new Set(days).size !== days.length) {
    throw new DenyError('ERR_HOURS_INVALID', `${field}: a weekday appears twice in one window`);
  }
  return { days, start: Number(m[2]) * 60 + Number(m[3]), end: Number(m[4]) * 60 + Number(m[5]) };
}

/** An array of 1 to 32 window strings, parsed. */
export function validateWindows(value, field = 'hours') {
  if (!Array.isArray(value)) {
    throw new DenyError('ERR_HOURS_INVALID', `${field} is an array of window strings`);
  }
  if (value.length < 1 || value.length > MAX_WINDOWS) {
    throw new DenyError('ERR_HOURS_INVALID',
      `${field} carries ${value.length} windows; it carries 1 to ${MAX_WINDOWS}, or is omitted`);
  }
  return value.map((w) => parseWindow(w, field));
}

/**
 * A zone name this relying party's copy of the database contains. A name that
 * differs from the database's only in case is refused: the database names are
 * what the draft points to, and equality between two zones (§8.4) is exact.
 */
export function validateZone(value, field = 'hours_zone') {
  if (typeof value !== 'string' || !ZONE_NAME.test(value)) {
    throw new DenyError('ERR_HOURS_INVALID', `${field} is an IANA time zone name, not an offset`);
  }
  let resolved;
  try {
    resolved = new Intl.DateTimeFormat('en-US', { timeZone: value }).resolvedOptions().timeZone;
  } catch {
    throw new DenyError('ERR_HOURS_INVALID', `${field} names no zone in this relying party's time zone database`);
  }
  if (resolved !== value && resolved.toLowerCase() === value.toLowerCase()) {
    throw new DenyError('ERR_HOURS_INVALID', `${field} differs in case from the database name ${resolved}`);
  }
  return value;
}

/**
 * The windows member and its zone, present together or not at all, each
 * well formed. Returns the parsed windows, or null when both are absent.
 */
export function validateHoursPair(obj, windowsKey, zoneKey) {
  const hasWindows = windowsKey in obj;
  const hasZone = zoneKey in obj;
  if (hasWindows !== hasZone) {
    throw new DenyError('ERR_HOURS_INVALID',
      `${hasWindows ? windowsKey : zoneKey} is present without ${hasWindows ? zoneKey : windowsKey}; they are present together or not at all`);
  }
  if (!hasWindows) return null;
  const windows = validateWindows(obj[windowsKey], windowsKey);
  validateZone(obj[zoneKey], zoneKey);
  return windows;
}

const WEEKDAY_SHORT = { Mon: 0, Tue: 1, Wed: 2, Thu: 3, Fri: 4, Sat: 5, Sun: 6 };

/** The wall-clock weekday (0 = Monday) and minute of the day at `now` in `zone`. */
export function localTime(now, zone) {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: zone, weekday: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
  }).formatToParts(now);
  const get = (type) => parts.find((p) => p.type === type)?.value;
  const weekday = WEEKDAY_SHORT[get('weekday')];
  const minute = Number(get('hour')) * 60 + Number(get('minute'));
  if (weekday === undefined || !Number.isInteger(minute)) {
    throw new DenyError('ERR_NO_TRUSTED_TIME', `local time in ${zone} could not be determined`);
  }
  return { weekday, minute };
}

/** Does one parsed window cover this local weekday and minute? */
function covers(win, { weekday, minute }) {
  if (win.start < win.end) return win.days.includes(weekday) && minute >= win.start && minute < win.end;
  // End at or before start: from start on the listed day, through midnight,
  // to end on the next (end = start makes that a whole day).
  const previous = (weekday + 6) % 7;
  return (win.days.includes(weekday) && minute >= win.start) || (win.days.includes(previous) && minute < win.end);
}

/** Is `now`, read in `zone`, within at least one of the parsed windows? */
export function isWithin(windows, zone, now) {
  const local = localTime(now, zone);
  return windows.some((w) => covers(w, local));
}

const isTrustedInstant = (now) => now instanceof Date && !Number.isNaN(now.getTime());

/**
 * §8.4 — each time a relying party authorizes an action by an agent: the
 * current time, from a source it trusts, within AllowedHours where present
 * and within the Hours of the policy in force where present. Without a time
 * it can trust, it refuses (§15.1), whether or not a window is present.
 *
 * @param {object} opts
 * @param {object} opts.template      the acting agent's Agent Template members
 * @param {object|null} [opts.policy] the body of the policy in force for it
 * @param {Date} opts.now             the relying party's own clock, never the agent's
 */
export function assertWithinHours({ template, policy = null, now }) {
  if (!isTrustedInstant(now)) {
    throw new DenyError('ERR_NO_TRUSTED_TIME', 'no current time from a source this relying party trusts');
  }
  const allowed = validateHoursPair(template ?? {}, 'allowed_hours', 'allowed_hours_zone');
  if (allowed && !isWithin(allowed, template.allowed_hours_zone, now)) {
    throw new DenyError('ERR_OUTSIDE_HOURS',
      `${now.toISOString()} is outside the template's AllowedHours (${template.allowed_hours_zone})`);
  }
  const hours = policy ? validateHoursPair(policy, 'hours', 'hours_zone') : null;
  if (hours && !isWithin(hours, policy.hours_zone, now)) {
    throw new DenyError('ERR_OUTSIDE_HOURS',
      `${now.toISOString()} is outside the Hours of the policy in force (${policy.hours_zone})`);
  }
}

/** The minutes of the week (0 = Monday 00:00) a set of parsed windows covers. */
function weekCoverage(windows) {
  const covered = new Uint8Array(7 * 1440);
  for (const w of windows) {
    const length = w.end > w.start ? w.end - w.start : w.end + 1440 - w.start;
    for (const day of w.days) {
      for (let i = 0; i < length; i++) covered[(day * 1440 + w.start + i) % covered.length] = 1;
    }
  }
  return covered;
}

/**
 * §8.3 — does Hours state only time AllowedHours also covers? Decided on local
 * times alone, which holds because the two zones are equal (§8.4).
 */
export function hoursWithin(hours, allowed) {
  const inner = weekCoverage(hours);
  const outer = weekCoverage(allowed);
  return inner.every((v, i) => !v || outer[i]);
}
