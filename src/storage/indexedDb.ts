const DB_NAME = 'sentinel_x_security_db';
const DB_VERSION = 1;

export type StoreName =
  | 'scan_history'
  | 'forensics_investigations'
  | 'download_history'
  | 'privacy_reports'
  | 'soc_events'
  | 'audit_trail'
  | 'notifications'
  | 'ai_conversations';

const ALL_STORES: StoreName[] = [
  'scan_history',
  'forensics_investigations',
  'download_history',
  'privacy_reports',
  'soc_events',
  'audit_trail',
  'notifications',
  'ai_conversations',
];

// Fallback in-memory storage for headless/test environments without IndexedDB
const memoryFallback = new Map<StoreName, Map<string, unknown>>();
for (const s of ALL_STORES) memoryFallback.set(s, new Map());

function hasIndexedDb(): boolean {
  return typeof indexedDB !== 'undefined';
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      for (const storeName of ALL_STORES) {
        if (!db.objectStoreNames.contains(storeName)) {
          const keyPath = storeName === 'privacy_reports' ? 'siteDomain' : 'id';
          db.createObjectStore(storeName, { keyPath });
        }
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function putRecord<T extends Record<string, unknown>>(
  storeName: StoreName,
  record: T
): Promise<void> {
  const keyField = storeName === 'privacy_reports' ? 'siteDomain' : 'id';
  const key = String(record[keyField] ?? '');
  if (!hasIndexedDb()) {
    memoryFallback.get(storeName)?.set(key, record);
    return;
  }
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).put(record);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function getAllRecords<T>(storeName: StoreName): Promise<T[]> {
  if (!hasIndexedDb()) {
    return Array.from(memoryFallback.get(storeName)?.values() ?? []) as T[];
  }
  const db = await openDb();
  return new Promise<T[]>((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const req = tx.objectStore(storeName).getAll();
    req.onsuccess = () => resolve((req.result ?? []) as T[]);
    req.onerror = () => reject(req.error);
  });
}

export async function deleteRecord(storeName: StoreName, key: string): Promise<void> {
  if (!hasIndexedDb()) {
    memoryFallback.get(storeName)?.delete(key);
    return;
  }
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function clearStore(storeName: StoreName): Promise<void> {
  if (!hasIndexedDb()) {
    memoryFallback.get(storeName)?.clear();
    return;
  }
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).clear();
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function clearAllStores(): Promise<void> {
  for (const store of ALL_STORES) {
    await clearStore(store);
  }
}

export async function purgeExpiredRecords(retentionDays: number): Promise<number> {
  if (retentionDays <= 0) return 0;
  const cutoff = Date.now() - retentionDays * 24 * 60 * 60 * 1000;
  let removed = 0;

  for (const store of ALL_STORES) {
    if (store === 'privacy_reports') continue;
    const records = await getAllRecords<{ id: string; timestamp?: string }>(store);
    for (const rec of records) {
      if (rec.timestamp) {
        const ts = Date.parse(rec.timestamp);
        if (!Number.isNaN(ts) && ts < cutoff) {
          await deleteRecord(store, rec.id);
          removed++;
        }
      }
    }
  }
  return removed;
}

export function sanitizeCsvCell(value: unknown): string {
  const str = String(value ?? '');
  const formulaSafe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${formulaSafe.replace(/"/g, '""')}"`;
}

export function exportRecordsToCsv<T extends Record<string, unknown>>(
  rows: T[],
  columns: Array<{ key: keyof T; label: string }>
): string {
  const header = columns.map((c) => sanitizeCsvCell(c.label)).join(',');
  const lines = rows.map((row) =>
    columns.map((c) => sanitizeCsvCell(row[c.key])).join(',')
  );
  return [header, ...lines].join('\n');
}
