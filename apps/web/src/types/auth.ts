// src/types/auth.ts
// Mirrors UserResponse and LoginResponse in crates/vt-api/src/routes/auth.rs. Keep both in sync.

/** An account, as the API describes it. The password hash is never sent. */
export interface User {
  id: string;
  name: string;
  email: string;
  /** Admins can delete all anonymous scans. */
  is_admin: boolean;
}

export interface LoginResponse {
  /** Sent back on later requests as "Authorization: Bearer <token>". */
  token: string;
  /** ISO 8601 timestamp: after it the token stops working. */
  expires_at: string;
  user: User;
}
