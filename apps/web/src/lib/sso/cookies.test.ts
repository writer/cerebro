import { describe, expect, it } from "vitest";
import { NextResponse } from "next/server";

import { idHintCookieName } from "./config";
import {
  clearIdTokenHintCookie,
  ID_HINT_MAX_PARTS,
  ID_HINT_PART_CHARS,
  readIdTokenHint,
  setIdTokenHintCookie,
} from "./cookies";

const setCookiePairs = (response: NextResponse) =>
  response.headers.getSetCookie().map((line) => line.slice(0, line.indexOf(";")));

const hintCookieHeader = (response: NextResponse) =>
  setCookiePairs(response)
    .filter((pair) => pair.startsWith(idHintCookieName()))
    .join("; ");

const headersFrom = (cookieHeader: string) => new Headers({ cookie: cookieHeader });

describe("id_token_hint cookie chunking", () => {
  it("round-trips a short token through a single cookie", () => {
    const response = new NextResponse();
    const token = "header.payload.signature";
    setIdTokenHintCookie(response, token, 3600);
    const pairs = setCookiePairs(response);
    expect(pairs.filter((pair) => pair.startsWith(idHintCookieName()))).toHaveLength(1);
    expect(readIdTokenHint(headersFrom(hintCookieHeader(response)))).toBe(token);
  });

  it("splits oversized tokens and reassembles them byte-for-byte", () => {
    const response = new NextResponse();
    const token = "x".repeat(ID_HINT_PART_CHARS * 2 + 17);
    setIdTokenHintCookie(response, token, 3600);
    const parts = setCookiePairs(response).filter((pair) => pair.startsWith(idHintCookieName()));
    expect(parts).toHaveLength(3);
    for (const pair of parts) {
      expect(pair.length).toBeLessThan(4096);
    }
    expect(readIdTokenHint(headersFrom(hintCookieHeader(response)))).toBe(token);
  });

  it("fails closed when a continuation part is missing", () => {
    const response = new NextResponse();
    const token = "x".repeat(ID_HINT_PART_CHARS + 10);
    setIdTokenHintCookie(response, token, 3600);
    const base = `${idHintCookieName()}=`;
    const firstOnly = setCookiePairs(response).find((pair) => pair.startsWith(base) && !pair.startsWith(`${idHintCookieName()}.`));
    expect(readIdTokenHint(headersFrom(firstOnly ?? ""))).toBeNull();
  });

  it("stores nothing when the token exceeds the part budget", () => {
    const response = new NextResponse();
    setIdTokenHintCookie(response, "x".repeat(ID_HINT_PART_CHARS * ID_HINT_MAX_PARTS + 1), 3600);
    expect(setCookiePairs(response).filter((pair) => pair.startsWith(idHintCookieName()))).toHaveLength(0);
  });

  it("rejects a legacy un-chunked value", () => {
    expect(readIdTokenHint(headersFrom(`${idHintCookieName()}=legacytoken`))).toBeNull();
  });

  it("returns null with no hint cookie", () => {
    expect(readIdTokenHint(new Headers())).toBeNull();
  });

  it("clears every part slot", () => {
    const response = new NextResponse();
    clearIdTokenHintCookie(response);
    const cleared = setCookiePairs(response).filter((pair) => pair.startsWith(idHintCookieName()));
    expect(cleared).toHaveLength(ID_HINT_MAX_PARTS);
    expect(response.headers.getSetCookie().every((line) => line.includes("Expires=") || line.includes("Max-Age=0"))).toBe(true);
  });
});
