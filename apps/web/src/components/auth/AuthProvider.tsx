// src/components/auth/AuthProvider.tsx
// Keeps the signed-in user for the whole app. At startup, a token found in the browser is
// checked with the server: a good one restores the user, a bad or expired one is dropped.
import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import { getMe, loginAccount, logoutAccount, registerAccount } from "../../lib/api";
import { clearToken, getToken, setToken, setUnauthorizedHandler } from "../../lib/auth";
import { AuthContext } from "../../lib/authContext";
import type { User } from "../../types/auth";

export default function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  // Only "loading" when there is a stored token to check.
  const [loading, setLoading] = useState(() => getToken() !== null);

  // When the server rejects the token later on (expired), sign the user out of the page too.
  useEffect(() => {
    setUnauthorizedHandler(() => setUser(null));
    return () => setUnauthorizedHandler(null);
  }, []);

  // Restore the session after a page reload.
  useEffect(() => {
    if (getToken() === null) {
      return;
    }
    let active = true; // ignore the answer if the page was closed before it arrived

    getMe()
      .then((me) => {
        if (active) setUser(me);
      })
      .catch(() => {
        // An unknown or expired token was already forgotten by the API client.
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, []);

  async function login(email: string, password: string) {
    const session = await loginAccount(email, password);
    setToken(session.token);
    setUser(session.user);
  }

  async function register(name: string, email: string, password: string) {
    await registerAccount(name, email, password);
    await login(email, password);
  }

  async function logout() {
    try {
      await logoutAccount(); // ends the session on the server too
    } catch {
      // Even if the server cannot be reached, the user leaves on this device.
    }
    clearToken();
    setUser(null);
  }

  return (
    <AuthContext.Provider value={{ user, loading, login, register, logout }}>
      {children}
    </AuthContext.Provider>
  );
}
