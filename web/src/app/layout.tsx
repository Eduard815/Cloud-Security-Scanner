import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "Cloud Security Scanner",
  description: "Defensive, local-first CSPM",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <a href="#main" className="muted" style={{ position: "absolute", left: -9999 }}>
          Skip to content
        </a>
        <header className="top">
          <span className="brand">Cloud Security Scanner</span>
          <nav aria-label="main">
            <Link href="/">Overview</Link>
            <Link href="/scans">Scans</Link>
            <Link href="/drift">Drift</Link>
            <Link href="/settings">Reports &amp; settings</Link>
            <Link href="/login">Onboarding</Link>
          </nav>
        </header>
        <main id="main">{children}</main>
      </body>
    </html>
  );
}
