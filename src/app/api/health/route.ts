import { NextResponse } from "next/server";
import { pool } from "@/db";

export async function GET() {
  try {
    await pool.query("SELECT 1");
    return NextResponse.json({
      status: "ok",
      service: "ir-command",
      serverTimeUtc: new Date().toISOString(),
    });
  } catch {
    return NextResponse.json(
      {
        status: "degraded",
        error: "Service unavailable",
      },
      { status: 503 }
    );
  }
}
