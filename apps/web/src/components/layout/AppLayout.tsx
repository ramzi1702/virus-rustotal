// src/components/layout/AppLayout.tsx
import { useState } from "react";
import { Outlet, useLocation } from "react-router-dom";
import Sidebar from "./Sidebar";
import Header from "./Header";

export default function AppLayout() {
  const { pathname } = useLocation();
  // Le menu mobile est lié à la page sur laquelle il a été ouvert :
  // une navigation change `pathname`, ce qui le referme sans effet de bord.
  const [openedOn, setOpenedOn] = useState<string | null>(null);
  const menuOpen = openedOn === pathname;

  const closeMenu = () => setOpenedOn(null);
  const toggleMenu = () => setOpenedOn((o) => (o === pathname ? null : pathname));

  return (
    <div className="app">
      <Sidebar open={menuOpen} />
      {menuOpen && <div className="backdrop" onClick={closeMenu} />}
      <div className="main">
        <Header onMenuClick={toggleMenu} />
        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
