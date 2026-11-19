// src/lib/auth.ts
// Where the session token is kept in the browser, and how the app learns that the
// server no longer accepts it.
//
// The token lives in localStorage, so a page reload keeps the user signed in. The trade-off
// is that a script running on the page could read it. That is the reason the site sends a
// strict Content-Security-Policy (VR-113): it only lets scripts from the site itself run.

const TOKEN_KEY = "vt_token";

export function getToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY);
  } catch {
    return null; // storage blocked by the browser: the user is simply signed out
  }
}

export function setToken(token: string): void {
  try {
    localStorage.setItem(TOKEN_KEY, token);
  } catch {
    // Storage blocked: the session lasts until the page is reloaded.
  }
}

export function clearToken(): void {
  try {
    localStorage.removeItem(TOKEN_KEY);
  } catch {
    // Nothing to remove.
  }
}

let unauthorizedHandler: (() => void) | null = null;

/** The app registers one function, called when the server rejects the stored token. */
export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

/** The server said the token is wrong or expired: forget it and tell the app. */
export function notifyUnauthorized(): void {
  clearToken();
  unauthorizedHandler?.();
}
