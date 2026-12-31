export interface OfflineQueueItem {
  id: string;
  url: string;
  method: "POST" | "PATCH";
  payload: Record<string, unknown>;
  file?: {
    name: string;
    type: string;
    base64: string;
  };
  capturedAtClient: string;
  sha256AtCapture: string;
  status: "pending" | "conflict" | "error";
  conflictDetail?: string;
}

const DB_NAME = "ir_command_offline_v1";
const DB_VERSION = 2;
const STORE_CACHE = "encrypted_cache";
const STORE_QUEUE = "encrypted_queue";
const STORE_KEYS = "crypto_keys";
const AES_KEY_ID = "aes_gcm_key";
const LEGACY_KEY_STORAGE = "ir_cmd_offline_key_jwk";

async function getOrCreateAesKey(): Promise<CryptoKey> {
  if (typeof window === "undefined" || !window.crypto?.subtle) {
    throw new Error("Web Crypto subtle API unavailable");
  }
  window.localStorage.removeItem(LEGACY_KEY_STORAGE);

  const db = await openDb();
  const existing = await new Promise<CryptoKey | undefined>((resolve, reject) => {
    const tx = db.transaction(STORE_KEYS, "readonly");
    const req = tx.objectStore(STORE_KEYS).get(AES_KEY_ID);
    req.onsuccess = () => resolve(req.result as CryptoKey | undefined);
    req.onerror = () => reject(req.error);
  });

  if (existing) {
    return existing;
  }

  const key = await window.crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );

  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_KEYS, "readwrite");
    tx.objectStore(STORE_KEYS).put(key, AES_KEY_ID);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });

  return key;
}

export async function encryptJsonWithWebCrypto(
  key: CryptoKey,
  value: unknown
): Promise<{ iv: number[]; data: number[] }> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(JSON.stringify(value));
  const cipherBuf = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoded
  );
  return {
    iv: Array.from(iv),
    data: Array.from(new Uint8Array(cipherBuf)),
  };
}

export async function decryptJsonWithWebCrypto<T>(
  key: CryptoKey,
  encrypted: { iv: number[]; data: number[] }
): Promise<T> {
  const plainBuf = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv: new Uint8Array(encrypted.iv) },
    key,
    new Uint8Array(encrypted.data)
  );
  return JSON.parse(new TextDecoder().decode(plainBuf)) as T;
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_CACHE)) {
        db.createObjectStore(STORE_CACHE);
      }
      if (!db.objectStoreNames.contains(STORE_QUEUE)) {
        db.createObjectStore(STORE_QUEUE, { keyPath: "id" });
      }
      if (!db.objectStoreNames.contains(STORE_KEYS)) {
        db.createObjectStore(STORE_KEYS);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function setEncryptedCache(cacheKey: string, value: unknown): Promise<void> {
  if (typeof indexedDB === "undefined") return;
  const key = await getOrCreateAesKey();
  const payload = await encryptJsonWithWebCrypto(key, value);
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_CACHE, "readwrite");
    tx.objectStore(STORE_CACHE).put(payload, cacheKey);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function getEncryptedCache<T>(cacheKey: string): Promise<T | null> {
  if (typeof indexedDB === "undefined") return null;
  const key = await getOrCreateAesKey();
  const db = await openDb();
  const record = await new Promise<{ iv: number[]; data: number[] } | undefined>(
    (resolve, reject) => {
      const tx = db.transaction(STORE_CACHE, "readonly");
      const req = tx.objectStore(STORE_CACHE).get(cacheKey);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    }
  );
  if (!record) return null;
  return await decryptJsonWithWebCrypto<T>(key, record);
}

function uint8ToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function base64ToUint8(b64: string): Uint8Array {
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export async function enqueueOfflineAction(params: {
  url: string;
  method: "POST" | "PATCH";
  payload: Record<string, unknown>;
  rawBytesForHash?: Uint8Array;
  fileMeta?: { name: string; type: string };
}): Promise<OfflineQueueItem> {
  const capturedAtClient = new Date().toISOString();
  const hashSource =
    params.rawBytesForHash ??
    new TextEncoder().encode(JSON.stringify(params.payload));
  const copy = new Uint8Array(hashSource.length);
  copy.set(hashSource);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", copy);
  const sha256AtCapture = Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  const item: OfflineQueueItem = {
    id: globalThis.crypto.randomUUID(),
    url: params.url,
    method: params.method,
    payload: {
      ...params.payload,
      collectedAtClient: capturedAtClient,
      sha256Client: sha256AtCapture,
      isOfflineQueued: true,
    },
    ...(params.rawBytesForHash && params.fileMeta
      ? {
          file: {
            name: params.fileMeta.name,
            type: params.fileMeta.type,
            base64: uint8ToBase64(params.rawBytesForHash),
          },
        }
      : {}),
    capturedAtClient,
    sha256AtCapture,
    status: "pending",
  };

  if (typeof indexedDB !== "undefined") {
    const key = await getOrCreateAesKey();
    const enc = await encryptJsonWithWebCrypto(key, item);
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_QUEUE, "readwrite");
      tx.objectStore(STORE_QUEUE).put({ id: item.id, enc });
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  return item;
}

export async function listOfflineQueue(): Promise<OfflineQueueItem[]> {
  if (typeof indexedDB === "undefined") return [];
  const key = await getOrCreateAesKey();
  const db = await openDb();
  const rows = await new Promise<Array<{ id: string; enc: { iv: number[]; data: number[] } }>>(
    (resolve, reject) => {
      const tx = db.transaction(STORE_QUEUE, "readonly");
      const req = tx.objectStore(STORE_QUEUE).getAll();
      req.onsuccess = () => resolve(req.result ?? []);
      req.onerror = () => reject(req.error);
    }
  );

  const items: OfflineQueueItem[] = [];
  for (const r of rows) {
    try {
      items.push(await decryptJsonWithWebCrypto<OfflineQueueItem>(key, r.enc));
    } catch {
      // Skip unreadable entries
    }
  }
  return items;
}

export async function removeOfflineQueueItem(id: string): Promise<void> {
  if (typeof indexedDB === "undefined") return;
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_QUEUE, "readwrite");
    tx.objectStore(STORE_QUEUE).delete(id);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function flushOfflineQueue(): Promise<{
  synced: number;
  conflicts: OfflineQueueItem[];
}> {
  const items = await listOfflineQueue();
  let synced = 0;
  const conflicts: OfflineQueueItem[] = [];

  for (const item of items) {
    if (item.status === "conflict") {
      conflicts.push(item);
      continue;
    }
    try {
      let res: Response;
      if (item.file) {
        const form = new FormData();
        for (const [k, v] of Object.entries(item.payload)) {
          if (v !== undefined && v !== null) {
            form.set(k, typeof v === "object" ? JSON.stringify(v) : String(v));
          }
        }
        const bytes = base64ToUint8(item.file.base64);
        const ab = new ArrayBuffer(bytes.byteLength);
        new Uint8Array(ab).set(bytes);
        form.set(
          "file",
          new Blob([ab], { type: item.file.type || "application/octet-stream" }),
          item.file.name
        );
        res = await fetch(item.url, {
          method: item.method,
          body: form,
        });
      } else {
        res = await fetch(item.url, {
          method: item.method,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(item.payload),
        });
      }
      if (res.status === 409) {
        const d = await res.json().catch(() => ({}));
        const updated: OfflineQueueItem = {
          ...item,
          status: "conflict",
          conflictDetail: d.error ?? "409 Conflict with server state",
        };
        conflicts.push(updated);
        const key = await getOrCreateAesKey();
        const enc = await encryptJsonWithWebCrypto(key, updated);
        const db = await openDb();
        await new Promise<void>((resolve, reject) => {
          const tx = db.transaction(STORE_QUEUE, "readwrite");
          tx.objectStore(STORE_QUEUE).put({ id: item.id, enc });
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error);
        });
      } else if (res.ok) {
        await removeOfflineQueueItem(item.id);
        synced += 1;
      }
    } catch {
      // Still offline
      break;
    }
  }

  return { synced, conflicts };
}

const OWNER_STORAGE = "ir_cmd_offline_owner";

/**
 * Binds the local offline store to the signed-in user.
 * If a different user signs in, wipes the previous user's offline store first.
 */
export async function bindOfflineStoreToUser(userId: string): Promise<void> {
  if (typeof window === "undefined") return;
  const previousOwner = window.localStorage.getItem(OWNER_STORAGE);
  if (previousOwner && previousOwner !== userId) {
    await wipeOfflineStore();
  }
  window.localStorage.setItem(OWNER_STORAGE, userId);
}

/**
 * Clears API/read caches on normal session expiry while preserving the encrypted
 * offline capture queue and its CryptoKey until synced or explicitly discarded.
 */
export async function wipeOfflineCachesOnly(): Promise<void> {
  if (typeof indexedDB !== "undefined") {
    try {
      const db = await openDb();
      await new Promise<void>((resolve) => {
        const tx = db.transaction(STORE_CACHE, "readwrite");
        tx.objectStore(STORE_CACHE).clear();
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      });
    } catch {
      // Ignore if DB does not exist yet
    }
  }
  if (typeof caches !== "undefined") {
    const names = await caches.keys();
    await Promise.all(names.map((n) => caches.delete(n)));
  }
}

/**
 * Clears all local encrypted offline caches and service worker storage
 * when a session is revoked remotely, a different user signs in, or on confirmed sign-out.
 */
export async function wipeOfflineStore(): Promise<void> {
  if (typeof window !== "undefined") {
    window.localStorage.removeItem(LEGACY_KEY_STORAGE);
    window.localStorage.removeItem(OWNER_STORAGE);
  }
  if (typeof indexedDB !== "undefined") {
    await new Promise<void>((resolve) => {
      const req = indexedDB.deleteDatabase(DB_NAME);
      req.onsuccess = () => resolve();
      req.onerror = () => resolve();
      req.onblocked = () => resolve();
    });
  }
  if (typeof caches !== "undefined") {
    const names = await caches.keys();
    await Promise.all(names.map((n) => caches.delete(n)));
  }
}
