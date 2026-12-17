// Keeps the identity { keyId, privateKey } in IndexedDB so it survives page reloads.
// IndexedDB can store a CryptoKey directly, and a non-extractable key stays non-extractable.

const DATABASE_NAME = 'signed-api-poc';
const STORE_NAME = 'identity';
const RECORD_KEY = 'current';

export const loadSavedIdentity = () => runInStore('readonly', (store) => store.get(RECORD_KEY));
export const saveIdentity = (identity) => runInStore('readwrite', (store) => store.put(identity, RECORD_KEY));
export const deleteSavedIdentity = () => runInStore('readwrite', (store) => store.delete(RECORD_KEY));

async function runInStore(mode, operation) {
  const database = await openDatabase();
  return new Promise((resolve, reject) => {
    const transaction = database.transaction(STORE_NAME, mode);
    const request = operation(transaction.objectStore(STORE_NAME));
    transaction.oncomplete = () => {
      database.close();
      resolve(request.result);
    };
    transaction.onerror = () => {
      database.close();
      reject(transaction.error);
    };
  });
}

function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DATABASE_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE_NAME);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}
