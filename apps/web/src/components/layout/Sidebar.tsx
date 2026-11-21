import { NavLink, useLocation } from "react-router-dom";
import { useAuth } from "../../lib/authContext";

export default function Sidebar({ open, inert }: { open: boolean; inert: boolean }) {
  const { pathname } = useLocation();
  const onUpload = pathname === "/scans/upload";
  const { user, loading, logout } = useAuth();
  const onUrls = pathname.startsWith("/urls");

  const links = [
    // Active on /scans and /scans/:id, but not on /scans/upload
    { to: "/scans", label: "Scans", active: pathname.startsWith("/scans") && !onUpload },
    { to: "/scans/upload", label: "Upload", active: onUpload },
    { to: "/urls", label: "Check a URL", active: onUrls },
    { to: "/leaderboard", label: "Leaderboard", active: pathname.startsWith("/leaderboard") },
  ];

  return (
    <aside id="sidebar" className={`sidebar ${open ? "sidebar--open" : ""}`} inert={inert}>
      <div className="brand">
        <img src="/favicon.svg" alt="" width="26" height="26" />
        Virus RusTotal
      </div>
      <nav aria-label="Main navigation">
        {links.map(({ to, label, active }) => (
          <NavLink
            key={to}
            to={to}
            className={`nav-link ${active ? "nav-link--active" : ""}`}
          >
            {label}
          </NavLink>
        ))}
      </nav>

      <div className="account">
        {user ? (
          <>
            <p className="account__name">{user.name}</p>
            <p className="account__email">{user.email}</p>
            <button type="button" className="account__logout" onClick={logout}>
              Log out
            </button>
          </>
        ) : (
          // Nothing is shown while a stored token is being checked, to avoid a flash.
          !loading && (
            <nav aria-label="Account">
              <NavLink
                to="/login"
                className={`nav-link ${pathname === "/login" ? "nav-link--active" : ""}`}
              >
                Log in
              </NavLink>
              <NavLink
                to="/register"
                className={`nav-link ${pathname === "/register" ? "nav-link--active" : ""}`}
              >
                Sign up
              </NavLink>
            </nav>
          )
        )}
      </div>
    </aside>
  );
}
