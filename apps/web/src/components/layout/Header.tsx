// src/components/layout/Header.tsx
import type { RefObject } from "react";
import { useMatches } from "react-router-dom";

type RouteHandle = { title?: string };

type Props = {
  menuOpen: boolean;
  onMenuClick: () => void;
  burgerRef: RefObject<HTMLButtonElement | null>;
};

export default function Header({ menuOpen, onMenuClick, burgerRef }: Props) {
  const matches = useMatches();
  const title =
    [...matches]
      .reverse()
      .map((m) => (m.handle as RouteHandle | undefined)?.title)
      .find(Boolean) ?? "Virus Rustotal";

  return (
    <header className="header">
      <button
        ref={burgerRef}
        type="button"
        className="burger"
        onClick={onMenuClick}
        aria-label="Menu"
        aria-expanded={menuOpen}
        aria-controls="sidebar"
      >
        ☰
      </button>
      <h1>{title}</h1>
    </header>
  );
}
