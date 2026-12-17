// v1: one key per browser. Created on the first visit, then reused from IndexedDB.
import { registerNewKey } from './registerKey.js';
import { loadSavedIdentity, saveIdentity, deleteSavedIdentity } from './savedIdentity.js';

let identityPromise = null;

/** Returns { keyId, privateKey }. Concurrent callers share one load/registration. */
export function getIdentity() {
  identityPromise ??= loadOrRegisterIdentity().catch((error) => {
    identityPromise = null; // let the next call try again
    throw error;
  });
  return identityPromise;
}

/** Throws away the current key and registers a new one. */
export async function replaceIdentity() {
  identityPromise = null;
  await deleteSavedIdentity();
  return getIdentity();
}

async function loadOrRegisterIdentity() {
  const savedIdentity = await loadSavedIdentity();
  if (savedIdentity) return savedIdentity;

  const newIdentity = await registerNewKey();
  await saveIdentity(newIdentity);
  return newIdentity;
}
