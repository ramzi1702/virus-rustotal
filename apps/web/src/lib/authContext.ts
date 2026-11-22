// src/lib/authContext.ts
// The signed-in user, shared by the whole app. The provider is in
// components/auth/AuthProvider.tsx; any component reads the state with useAuth().
import { createContext, useContext } from "react";
import type { User } from "../types/auth";

export interface AuthState {
  /** The signed-in user, or null when nobody is signed in. */
  user: User | null;
  /** True while a stored token is being checked at startup. */
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  /** Creates the account, then signs in with it. */
  register: (name: string, email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
}

export const AuthContext = createContext<AuthState | null>(null);

export function useAuth(): AuthState {
  const state = useContext(AuthContext);
  if (state === null) {
    throw new Error("useAuth must be used inside <AuthProvider>");
  }
  return state;
}
