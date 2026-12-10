import { createHash, randomBytes } from "crypto";
import type { NextResponse } from "next/server";

import { cookiesSecure, idHintCookieName, sessionCookieName, txCookieName } from "./config";
import { TX_TTL_SECONDS } from "./tx";

const SESSION_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export const generateSessionToken = () => randomBytes(32).toString("base64url");

export const isWellFormedSessionToken = (token: string | null | undefined): token is string =>
  typeof token === "string" && SESSION_TOKEN_PATTERN.test(token);

/** Lowercase hex sha256 of the raw cookie token; the only form Go ever sees. */
export const sessionTokenHash = (token: string) => createHash("sha256").update(token, "utf8").digest("hex");

export const readCookie = (headers: Headers, name: string): string | null => {
  const header = headers.get("cookie");
  if (!header) return null;
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    if (part.slice(0, index).trim() !== name) continue;
    const value = part.slice(index + 1).trim();
    try {
      return decodeURIComponent(value);
    } catch {
      return null;
    }
  }
  return null;
};

export const readSessionToken = (headers: Headers) => {
  const token = readCookie(headers, sessionCookieName());
  return isWellFormedSessionToken(token) ? token : null;
};

export const readTxCookie = (headers: Headers) => readCookie(headers, txCookieName());

export const setSessionCookie = (response: NextResponse, token: string, maxAgeSeconds: number) => {
  response.cookies.set({
    name: sessionCookieName(),
    value: token,
    httpOnly: true,
    secure: cookiesSecure(),
    sameSite: "lax",
    path: "/",
    maxAge: Math.max(60, Math.floor(maxAgeSeconds)),
  });
};

export const clearSessionCookie = (response: NextResponse) => {
  response.cookies.set({
    name: sessionCookieName(),
    value: "",
    httpOnly: true,
    secure: cookiesSecure(),
    sameSite: "lax",
    path: "/",
    maxAge: 0,
  });
};

/**
 * The SAML HTTP-POST binding is a cross-site form POST, so the transaction cookie must be SameSite=None
 * (which browsers only honor with Secure). Plain-http development falls back to Lax.
 */
const txSameSite = () => (cookiesSecure() ? "none" : "lax");

export const setTxCookie = (response: NextResponse, sealed: string) => {
  response.cookies.set({
    name: txCookieName(),
    value: sealed,
    httpOnly: true,
    secure: cookiesSecure(),
    sameSite: txSameSite(),
    path: "/",
    maxAge: TX_TTL_SECONDS,
  });
};

export const clearTxCookie = (response: NextResponse) => {
  response.cookies.set({
    name: txCookieName(),
    value: "",
    httpOnly: true,
    secure: cookiesSecure(),
    sameSite: txSameSite(),
    path: "/",
    maxAge: 0,
  });
};

/**
 * The validated ID token, kept only so RP-initiated logout can send it as id_token_hint — Okta 400s
 * without it. Scoped to the logout route so the JWT never rides other requests. Browsers silently
 * drop Set-Cookie values near 4KB and IdP-issued JWTs exceed that when claims are large, so the token
 * is split across numbered cookie parts.
 */
export const ID_HINT_COOKIE_PATH = "/api/auth/logout";
export const ID_HINT_PART_CHARS = 3400;
export const ID_HINT_MAX_PARTS = 4;

const idHintCookiePartName = (index: number) => (index === 0 ? idHintCookieName() : `${idHintCookieName()}.${index + 1}`);

export const idHintCookiePartCount = (idToken: string) => Math.ceil(idToken.length / ID_HINT_PART_CHARS);

export const readIdTokenHint = (headers: Headers): string | null => {
  // Part 0 stores "N|chunk" so a dropped continuation is detectable — reassembly fails closed
  // rather than sending a truncated JWT the IdP would reject as an invalid hint.
  const first = readCookie(headers, idHintCookieName());
  if (!first) return null;
  const separator = first.indexOf("|");
  const parts = separator < 0 ? NaN : Number(first.slice(0, separator));
  if (!Number.isInteger(parts) || parts < 1 || parts > ID_HINT_MAX_PARTS) return null;
  let token = first.slice(separator + 1);
  for (let index = 1; index < parts; index++) {
    const part = readCookie(headers, idHintCookiePartName(index));
    if (part === null) return null;
    token += part;
  }
  return token;
};

export const setIdTokenHintCookie = (response: NextResponse, idToken: string, maxAgeSeconds: number) => {
  const parts = idHintCookiePartCount(idToken);
  if (parts > ID_HINT_MAX_PARTS) return;
  const maxAge = Math.max(60, Math.floor(maxAgeSeconds));
  for (let index = 0; index < parts; index++) {
    const chunk = idToken.slice(index * ID_HINT_PART_CHARS, (index + 1) * ID_HINT_PART_CHARS);
    response.cookies.set({
      name: idHintCookiePartName(index),
      value: index === 0 ? `${parts}|${chunk}` : chunk,
      httpOnly: true,
      secure: cookiesSecure(),
      sameSite: "lax",
      path: ID_HINT_COOKIE_PATH,
      maxAge,
    });
  }
};

export const clearIdTokenHintCookie = (response: NextResponse) => {
  for (let index = 0; index < ID_HINT_MAX_PARTS; index++) {
    response.cookies.set({
      name: idHintCookiePartName(index),
      value: "",
      httpOnly: true,
      secure: cookiesSecure(),
      sameSite: "lax",
      path: ID_HINT_COOKIE_PATH,
      maxAge: 0,
    });
  }
};
