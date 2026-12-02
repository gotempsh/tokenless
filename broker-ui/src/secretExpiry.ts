// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// A service's secret can carry the time it stops working upstream. The
// proxy stops sending it then, so the page flags it and asks for a new one.

/** Has the secret's deadline passed? False when it has none. */
export function secretExpired(notAfter: string | null | undefined, now: Date): boolean {
  if (!notAfter) return false;
  const at = Date.parse(notAfter);
  return !Number.isNaN(at) && at <= now.getTime();
}

/**
 * The deadline to send for a `datetime-local` input's value: `null` when
 * left empty, `undefined` with `problem` set when it can't be used.
 */
export function expiryToSend(local: string, now: Date): { value?: string | null; problem?: string } {
  if (local.trim() === "") return { value: null };
  const at = new Date(local);
  if (Number.isNaN(at.getTime())) return { problem: "Enter a date and time, or leave it empty." };
  if (at.getTime() <= now.getTime()) return { problem: "That time has passed; give when the new secret stops working." };
  return { value: at.toISOString() };
}

/** The longest "in N days" accepted for a secret's deadline: ten years. */
export const MAX_SECRET_DAYS = 3650;

/**
 * The deadline to send for "expires in N days", counted from `now`:
 * `null` when left empty, `undefined` with `problem` set when it can't be used.
 */
export function expiryInDays(days: string, now: Date): { value?: string | null; problem?: string } {
  const t = days.trim();
  if (t === "") return { value: null };
  if (!/^\d+$/.test(t)) return { problem: "Enter a whole number of days, or leave it empty." };
  const n = Number(t);
  if (n < 1 || n > MAX_SECRET_DAYS) return { problem: `Enter between 1 and ${MAX_SECRET_DAYS} days.` };
  return { value: new Date(now.getTime() + n * 86_400_000).toISOString() };
}

/**
 * What the expiry field shows: a problem found on submit (a date that passed
 * while the form was open) wins over the field's value as last typed, until
 * the field changes and the caller clears it.
 */
export function expiryShown(
  typed: { value?: string | null; problem?: string },
  submitProblem: string | undefined,
): { value?: string | null; problem?: string } {
  return submitProblem ? { problem: submitProblem } : typed;
}
