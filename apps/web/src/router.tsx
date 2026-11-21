// src/router.tsx
import { createBrowserRouter, Navigate } from "react-router-dom";
import AppLayout from "./components/layout/AppLayout";
import ScansPage from "./pages/ScansPage";
import UploadPage from "./pages/UploadPage";
import LoginPage from "./pages/LoginPage";
import RegisterPage from "./pages/RegisterPage";
import UrlCheckPage from "./pages/UrlCheckPage";
import LeaderboardPage from "./pages/LeaderboardPage";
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
      { path: "leaderboard", element: <LeaderboardPage />, handle: { title: "Leaderboard" } },
      { path: "urls", element: <UrlCheckPage />, handle: { title: "Check a URL" } },
      { path: "scans/:id", element: <ScanDetailPage />, handle: { title: "Scan details" } },
      { path: "login", element: <LoginPage />, handle: { title: "Log in" } },
      { path: "register", element: <RegisterPage />, handle: { title: "Sign up" } },
      { path: "*", element: <NotFoundPage />, handle: { title: "Not found" } },
    ],
  },
]);
