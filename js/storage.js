// IndexedDB persistence for the encrypted envelope. Only ciphertext is ever written here.

const DB_NAME = 'pass-vault';
const STORE = 'vault';
const KEY = 'current';

let dbPromise = null;

function openDb() {
  dbPromise ??= new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE);
    request.onsuccess = () => {
      const db = request.result;
      db.onversionchange = () => {
        db.close();
        dbPromise = null;
      };
      resolve(db);
    };
    request.onerror = () => {
      dbPromise = null;
      reject(request.error ?? new Error('Could not open browser storage.'));
    };
    request.onblocked = () => reject(new Error('Browser storage is blocked by another tab.'));
  });
  return dbPromise;
}

async function run(mode, operation) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    // "strict" asks the browser to flush to disk before reporting success.
    const tx = db.transaction(STORE, mode, mode === 'readwrite' ? { durability: 'strict' } : undefined);
    const request = operation(tx.objectStore(STORE));
    tx.oncomplete = () => resolve(request.result);
    tx.onerror = () => reject(tx.error ?? request.error);
    tx.onabort = () => reject(tx.error ?? new Error('The storage write was cancelled.'));
  });
}

export function isAvailable() {
  return typeof indexedDB !== 'undefined';
}

export async function loadEnvelope() {
  return (await run('readonly', (store) => store.get(KEY))) ?? null;
}

export function saveEnvelope(envelope) {
  return run('readwrite', (store) => store.put(envelope, KEY));
}

export function clearEnvelope() {
  return run('readwrite', (store) => store.delete(KEY));
}

/** Ask the browser not to evict this origin's storage under disk pressure. */
export async function requestPersistence() {
  try {
    return (await navigator.storage?.persist?.()) ?? false;
  } catch {
    return false;
  }
}
