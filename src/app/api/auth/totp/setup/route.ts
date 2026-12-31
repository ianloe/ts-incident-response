import { NextResponse } from "next/server";
import { db } from "@/db";
import { totpSecrets, webauthnCredentials } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, isReauthFresh, verifyCsrfOrigin } from "@/lib/auth";
import { encryptSecret } from "@/lib/crypto";
import { generateSecret, generateURI } from "otplib";
import QRCode from "qrcode";

export async function POST() {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser({ allowUnverifiedMfa: true });
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  // Changing or adding an MFA factor requires re-authentication within 5 minutes
  // once the user already has at least one enrolled factor.
  const existingPasskeys = await db
    .select({ id: webauthnCredentials.id })
    .from(webauthnCredentials)
    .where(eq(webauthnCredentials.userId, user.id))
    .limit(1);

  const hasExistingMfa = user.totpEnabled || existingPasskeys.length > 0;
  if (hasExistingMfa && !isReauthFresh(user.reauthVerifiedAt, 5)) {
    return NextResponse.json(
      { error: "Re-authentication within the last 5 minutes is required to change MFA." },
      { status: 401 }
    );
  }

  const secret = generateSecret();
  const otpauthUri = generateURI({
    issuer: "IR Command",
    label: user.email,
    secret,
  });
  const qrDataUrl = await QRCode.toDataURL(otpauthUri);

  // Store in pendingEncryptedSecret so the active encryptedSecret is never overwritten until verified
  await db
    .insert(totpSecrets)
    .values({
      userId: user.id,
      encryptedSecret: null,
      pendingEncryptedSecret: encryptSecret(secret),
      verifiedAt: null,
    })
    .onConflictDoUpdate({
      target: totpSecrets.userId,
      set: {
        pendingEncryptedSecret: encryptSecret(secret),
      },
    });

  return NextResponse.json({
    secret,
    otpauthUri,
    qrDataUrl,
  });
}
