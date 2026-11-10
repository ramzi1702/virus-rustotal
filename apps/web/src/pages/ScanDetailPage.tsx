// src/pages/ScanDetailPage.tsx
import { Link, useParams } from "react-router-dom";

export default function ScanDetailPage() {
  const { id } = useParams();
  return (
    <>
      <p>Details for scan <code>{id}</code> (GET /scans/{"{id}"}).</p>
      <Link to="/scans">← Back to scans</Link>
    </>
  );
}
