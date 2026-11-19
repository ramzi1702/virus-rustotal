import { NavLink, useLocation } from "react-router-dom";

export default function Sidebar({ open, inert }: { open: boolean; inert: boolean }) {
  const { pathname } = useLocation();
  const onUpload = pathname === "/scans/upload";

  const links = [
    // Active on /scans and /scans/:id, but not on /scans/upload
    { to: "/scans", label: "Scans", active: pathname.startsWith("/scans") && !onUpload },
    { to: "/scans/upload", label: "Upload", active: onUpload },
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
    </aside>
  );
}
