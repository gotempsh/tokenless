// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

import { describe, expect, test } from "bun:test";
import { expiryInDays, expiryShown, expiryToSend, MAX_SECRET_DAYS, secretExpired } from "./secretExpiry";

const now = new Date("2026-06-01T12:00:00Z");

describe("a secret's deadline", () => {
  test("is flagged once it has passed, and never when there is none", () => {
    expect(secretExpired(undefined, now)).toBe(false);
    expect(secretExpired(null, now)).toBe(false);
    expect(secretExpired("2026-06-01T11:59:59Z", now)).toBe(true);
    expect(secretExpired("2026-06-01T12:00:00Z", now)).toBe(true);
    expect(secretExpired("2026-06-01T12:00:01Z", now)).toBe(false);
  });

  test("left empty clears it; a past or unreadable time is refused before sending", () => {
    expect(expiryToSend("", now)).toEqual({ value: null });
    expect(expiryToSend("not a date", now).problem).toContain("Enter a date");
    expect(expiryToSend("2020-01-01T00:00", now).problem).toContain("has passed");
    const later = expiryToSend("2030-01-01T00:00", now);
    expect(later.problem).toBeUndefined();
    expect(Date.parse(later.value ?? "")).toBe(new Date("2030-01-01T00:00").getTime());
  });

  test("in N days counts whole days from now; empty clears it, anything else is refused", () => {
    expect(expiryInDays("", now)).toEqual({ value: null });
    expect(expiryInDays(" ", now)).toEqual({ value: null });
    expect(expiryInDays("30", now)).toEqual({ value: "2026-07-01T12:00:00.000Z" });
    expect(expiryInDays(String(MAX_SECRET_DAYS), now).problem).toBeUndefined();
    for (const bad of ["0", String(MAX_SECRET_DAYS + 1)]) {
      expect(expiryInDays(bad, now).problem).toContain("between 1 and");
    }
    for (const bad of ["1.5", "-3", "ten", "1e3"]) {
      expect(expiryInDays(bad, now).problem).toContain("whole number");
    }
  });

  test("a date that passed while the form was open is shown, not swallowed", () => {
    const deadline = new Date("2026-06-01T12:05").getTime();
    const typed = expiryToSend("2026-06-01T12:05", new Date(deadline - 60_000));
    expect(typed.problem).toBeUndefined();
    const atSubmit = expiryToSend("2026-06-01T12:05", new Date(deadline + 60_000));
    expect(atSubmit.problem).toContain("has passed");
    expect(expiryShown(typed, atSubmit.problem)).toEqual({ problem: atSubmit.problem });
    expect(expiryShown(typed, undefined)).toBe(typed);
  });
});
