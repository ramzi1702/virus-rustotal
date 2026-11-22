// src/components/layout/AppLayout.tsx
import { useEffect, useRef, useState } from "react";
import { Outlet, useLocation } from "react-router-dom";
import { useMediaQuery } from "../../lib/useMediaQuery";
import Sidebar from "./Sidebar";
import Header from "./Header";

/** Same breakpoint as the CSS that turns the sidebar into a slide-in menu. */
const MOBILE_QUERY = "(max-width: 768px)";

export default function AppLayout() {
  const { pathname } = useLocation();
  // Le menu mobile est lié à la page sur laquelle il a été ouvert :
  // une navigation change `pathname`, ce qui le referme sans effet de bord.
  const [openedOn, setOpenedOn] = useState<string | null>(null);
  const isMobile = useMediaQuery(MOBILE_QUERY);
  const menuOpen = isMobile && openedOn === pathname;
  const burgerRef = useRef<HTMLButtonElement>(null);

  /** Closes the menu and gives the focus back to the burger that opened it. */
  const closeMenu = () => {
    setOpenedOn(null);
    burgerRef.current?.focus();
  };
  const toggleMenu = () => setOpenedOn((o) => (o === pathname ? null : pathname));

  // While the menu is open: Escape closes it, and the focus moves into it.
  useEffect(() => {
    if (!menuOpen) return;
    document.querySelector<HTMLElement>("#sidebar a")?.focus();

    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setOpenedOn(null);
        burgerRef.current?.focus();
      }
    }
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [menuOpen]);

  return (
    <div className="app">
      {/* A closed slide-in menu is off screen: `inert` also keeps Tab out of it. */}
      <Sidebar open={menuOpen} inert={isMobile && !menuOpen} />
      {menuOpen && <div className="backdrop" onClick={closeMenu} />}
      <div className="main">
        <Header menuOpen={menuOpen} onMenuClick={toggleMenu} burgerRef={burgerRef} />
        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
