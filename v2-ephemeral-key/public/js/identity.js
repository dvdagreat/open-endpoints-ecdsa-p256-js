// v2: a new key on every page load, kept only in memory (nothing is saved).
import { registerNewKey } from './registerKey.js';

let identityPromise = null;

/** Returns { keyId, privateKey }. Concurrent callers share one registration. */
export function getIdentity() {
  identityPromise ??= registerNewKey().catch((error) => {
    identityPromise = null; // let the next call try again
    throw error;
  });
  return identityPromise;
}

/** Throws away the current key and registers a new one. */
export function replaceIdentity() {
  identityPromise = null;
  return getIdentity();
}
