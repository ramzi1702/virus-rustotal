// src/pages/NotFoundPage.tsx
import { Link } from "react-router-dom";

export default function NotFoundPage() {
  return (
    <>
      <p>This page does not exist.</p>
      <Link to="/scans">Go to scans</Link>
    </>
  );
}
