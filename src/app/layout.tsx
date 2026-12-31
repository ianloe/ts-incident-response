import type { Metadata, Viewport } from "next";
import { headers } from "next/headers";
import "./globals.css";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "IR Command | Out-of-Band Incident Response",
  description:
    "Production incident response and digital evidence custody platform by Ian Loe, Tactics Solutions.",
  icons: {
    icon: "/icon-192x192.png",
    apple: "/icon-192x192.png",
  },
};

export const viewport: Viewport = {
  themeColor: "#020617",
  width: "device-width",
  initialScale: 1,
};

export default async function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  // Reading headers() opts layout into dynamic rendering so Next.js attaches
  // the per-request CSP nonce to framework hydration scripts.
  await headers();
  return (
    <html lang="en-GB" className="dark">
      <body className="min-h-screen bg-slate-950 text-slate-100">
        {children}
      </body>
    </html>
  );
}
