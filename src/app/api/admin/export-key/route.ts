import { NextResponse } from "next/server";
import { getCurrentUser } from "@/lib/auth";
import { getExportSigningPublicKey } from "@/lib/export-bundle";

export async function GET() {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  return NextResponse.json(getExportSigningPublicKey());
}
