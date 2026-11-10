// src/router.tsx
import { createBrowserRouter, Navigate } from "react-router-dom";
import AppLayout from "./components/layout/AppLayout";
import ScansPage from "./pages/ScansPage";
import UploadPage from "./pages/UploadPage";
import ScanDetailPage from "./pages/ScanDetailPage";
import NotFoundPage from "./pages/NotFoundPage";

export const router = createBrowserRouter([
  {
    path: "/",
    element: <AppLayout />,
    children: [
      { index: true, element: <Navigate to="/scans" replace /> },
      { path: "scans", element: <ScansPage />, handle: { title: "Scans" } },
      { path: "scans/upload", element: <UploadPage />, handle: { title: "Upload a file" } },
      { path: "scans/:id", element: <ScanDetailPage />, handle: { title: "Scan details" } },
      { path: "*", element: <NotFoundPage />, handle: { title: "Not found" } },
    ],
  },
]);
