// src/pages/LoginPage.tsx
import { useState } from "react";
import type { FormEvent } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { useAuth } from "../lib/authContext";
import { ErrorMessage } from "../components/ui/States";

export default function LoginPage() {
  const { user, login } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Already signed in: nothing to do here.
  if (user) {
    return <Navigate to="/scans" replace />;
  }

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    if (busy) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await login(email, password);
      navigate("/scans");
    } catch (err) {
      // The API gives one message for a wrong email and a wrong password, and a
      // "try again later" message after too many failures.
      setError((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <form className="auth" onSubmit={onSubmit}>
      <label className="field">
        <span>Email</span>
        <input
          type="email"
          name="email"
          autoComplete="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          required
        />
      </label>

      <label className="field">
        <span>Password</span>
        <input
          type="password"
          name="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
        />
      </label>

      {error && <ErrorMessage message={error} />}

      <button type="submit" className="button" disabled={busy}>
        {busy ? "Logging in..." : "Log in"}
      </button>

      <p className="auth__alt">
        No account yet? <Link to="/register">Sign up</Link>
      </p>
    </form>
  );
}
