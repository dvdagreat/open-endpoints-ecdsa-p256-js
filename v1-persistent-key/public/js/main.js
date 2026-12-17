// Wires the demo buttons to the signed API client.
import { log, clearLog } from './log.js';
import { getIdentity, replaceIdentity } from './identity.js';
import { signedFetch, createSignedRequest, sendRequest } from './signedApi.js';

const DATA_PATH = '/api/data';
let lastRequest = null;

async function callApi() {
  const { request, response } = await signedFetch('GET', DATA_PATH);
  lastRequest = request;
  logResponse(`GET ${DATA_PATH}`, response);
}

async function sendBurstOfRequests() {
  for (let attempt = 1; attempt <= 15; attempt++) {
    const { request, response } = await signedFetch('GET', DATA_PATH);
    lastRequest = request;
    log(`#${attempt} -> ${response.status} ${response.data?.error ?? ''}`);
  }
}

async function replayLastRequest() {
  if (!lastRequest) return log('Nothing to replay yet: call the API first.');
  logResponse('Replay of last request (same headers)', await sendRequest(lastRequest));
}

async function sendTamperedRequest() {
  const request = await createSignedRequest('GET', DATA_PATH);
  // Edit a signed value after signing, as a user changing the request would.
  const { headers } = request.options;
  headers['X-Timestamp'] = String(Number(headers['X-Timestamp']) - 1);
  logResponse('Tampered request (X-Timestamp edited after signing)', await sendRequest(request));
}

function logResponse(label, { status, data, retryAfter }) {
  const retryNote = retryAfter ? ` (Retry-After: ${retryAfter}s)` : '';
  log(`${label} -> ${status}${retryNote}`, data);
}

async function showKeyId() {
  const { keyId } = await getIdentity();
  document.getElementById('key-id').textContent = keyId;
}

function onClick(buttonId, action) {
  document.getElementById(buttonId).addEventListener('click', async () => {
    try {
      await action();
      await showKeyId(); // the key may have been replaced during the action
    } catch (error) {
      log(`Error: ${error.message}`);
    }
  });
}

onClick('btn-call', callApi);
onClick('btn-burst', sendBurstOfRequests);
onClick('btn-replay', replayLastRequest);
onClick('btn-tamper', sendTamperedRequest);
onClick('btn-reset', replaceIdentity);
onClick('btn-clear', clearLog);

showKeyId().catch((error) => log(`Error: ${error.message}`));
