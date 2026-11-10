// src/components/layout/Header.tsx
import { useMatches } from "react-router-dom";

type RouteHandle = { title?: string };

export default function Header({ onMenuClick }: { onMenuClick: () => void }) {
  const matches = useMatches();
  const title =
    [...matches].reverse().map((m) => (m.handle as RouteHandle | undefined)?.title).find(Boolean) ??
    "Virus Rustotal";

  return (
    <header className="header">
      <button className="burger" onClick={onMenuClick} aria-label="Toggle menu">
        ☰
      </button>
      <h1>{title}</h1>
    </header>
  );
}
