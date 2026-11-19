// src/pages/RegisterPage.tsx
import { useState } from "react";
import type { FormEvent } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { useAuth } from "../lib/authContext";
import { ErrorMessage } from "../components/ui/States";

export default function RegisterPage() {
  const { user, register } = useAuth();
  const navigate = useNavigate();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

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
      // Creates the account, then signs in with it.
      await register(name, email, password);
      navigate("/scans");
    } catch (err) {
      // The API explains what is wrong: bad email, short password, email already used...
      setError((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <form className="auth" onSubmit={onSubmit}>
      <label className="field">
        <span>Name</span>
        <input
          type="text"
          name="name"
          autoComplete="name"
          maxLength={50}
          value={name}
          onChange={(e) => setName(e.target.value)}
          required
        />
      </label>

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
        <span>Password (8 characters or more)</span>
        <input
          type="password"
          name="password"
          autoComplete="new-password"
          minLength={8}
          maxLength={128}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
        />
      </label>

      {error && <ErrorMessage message={error} />}

      <button type="submit" className="button" disabled={busy}>
        {busy ? "Creating the account..." : "Sign up"}
      </button>

      <p className="auth__alt">
        Already have an account? <Link to="/login">Log in</Link>
      </p>
    </form>
  );
}
