import {
  CreateBucketCommand,
  GetObjectCommand,
  HeadBucketCommand,
  PutObjectCommand,
  PutObjectLegalHoldCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import crypto from "node:crypto";

export function createS3Client(): S3Client {
  return new S3Client({
    endpoint: process.env.S3_ENDPOINT ?? "http://localhost:9000",
    region: process.env.S3_REGION ?? "us-east-1",
    credentials: {
      accessKeyId: process.env.S3_ACCESS_KEY ?? "rustfsadmin",
      secretAccessKey: process.env.S3_SECRET_KEY ?? "rustfsadmin",
    },
    forcePathStyle: true,
  });
}

export async function ensureObjectLockBucket(client: S3Client, bucket: string) {
  try {
    await client.send(new HeadBucketCommand({ Bucket: bucket }));
  } catch {
    await client.send(
      new CreateBucketCommand({
        Bucket: bucket,
        ObjectLockEnabledForBucket: true,
      })
    );
  }
}

export async function putLockedEvidenceObject(params: {
  bucket: string;
  key: string;
  body: Buffer;
  contentType: string;
  retainUntil: Date;
  legalHold: boolean;
}): Promise<{ versionId: string | null; lockMode: string }> {
  const client = createS3Client();
  await ensureObjectLockBucket(client, params.bucket);

  const lockMode = process.env.S3_OBJECT_LOCK_MODE === "GOVERNANCE" ? "GOVERNANCE" : "COMPLIANCE";

  const res = await client.send(
    new PutObjectCommand({
      Bucket: params.bucket,
      Key: params.key,
      Body: params.body,
      ContentType: params.contentType,
      ChecksumSHA256: crypto.createHash("sha256").update(params.body).digest("base64"),
      ObjectLockMode: lockMode,
      ObjectLockRetainUntilDate: params.retainUntil,
      ObjectLockLegalHoldStatus: params.legalHold ? "ON" : "OFF",
    })
  );

  return {
    versionId: res.VersionId ?? null,
    lockMode,
  };
}

export async function setObjectLegalHold(params: {
  bucket: string;
  key: string;
  versionId?: string | null;
  enabled: boolean;
}) {
  const client = createS3Client();
  await client.send(
    new PutObjectLegalHoldCommand({
      Bucket: params.bucket,
      Key: params.key,
      VersionId: params.versionId ?? undefined,
      LegalHold: { Status: params.enabled ? "ON" : "OFF" },
    })
  );
}

export async function getEvidenceObjectBytes(bucket: string, key: string): Promise<Buffer> {
  const client = createS3Client();
  const res = await client.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
  if (!res.Body) {
    throw new Error(`Empty S3 body for ${key}`);
  }
  const bytes = await res.Body.transformToByteArray();
  return Buffer.from(bytes);
}
