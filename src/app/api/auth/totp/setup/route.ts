import { NextResponse } from "next/server";
import { db } from "@/db";
import { totpSecrets } from "@/db/schema";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { encryptSecret } from "@/lib/crypto";
import { generateSecret, generateURI } from "otplib";
import QRCode from "qrcode";

export async function POST() {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const secret = generateSecret();
  const otpauthUri = generateURI({
    issuer: "IR Command",
    label: user.email,
    secret,
  });
  const qrDataUrl = await QRCode.toDataURL(otpauthUri);

  await db
    .insert(totpSecrets)
    .values({
      userId: user.id,
      encryptedSecret: encryptSecret(secret),
      verifiedAt: null,
    })
    .onConflictDoUpdate({
      target: totpSecrets.userId,
      set: {
        encryptedSecret: encryptSecret(secret),
        verifiedAt: null,
      },
    });

  return NextResponse.json({
    secret,
    otpauthUri,
    qrDataUrl,
  });
}
