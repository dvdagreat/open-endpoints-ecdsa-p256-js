const logElement = document.getElementById('log');

/** Appends a timestamped line to the page log, with optional data shown as JSON. */
export function log(message, data) {
  const details = data === undefined ? '' : ` ${JSON.stringify(data, null, 2)}`;
  logElement.textContent += `[${new Date().toLocaleTimeString()}] ${message}${details}\n`;
  logElement.scrollTop = logElement.scrollHeight;
}

export function clearLog() {
  logElement.textContent = '';
}
