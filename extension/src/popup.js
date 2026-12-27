const DASHBOARD_URL = 'http://127.0.0.1:47831/';
const el = (id) => document.getElementById(id);
const toggles = [...document.querySelectorAll('input[data-key]')];
let busy = false;

function send(message) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(message, (response) => {
        if (chrome.runtime.lastError) resolve({ error: chrome.runtime.lastError.message });
        else resolve(response || {});
      });
    } catch (error) {
      resolve({ error: String(error && error.message ? error.message : error) });
    }
  });
}

function setChip(mode, text) {
  const chip = el('statusChip');
  chip.classList.toggle('offline', mode === 'offline');
  chip.classList.toggle('loading', mode === 'loading');
  el('chipText').textContent = text;
}

function timeAgo(ts) {
  if (!ts) return 'not synced yet';
  const seconds = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (seconds < 10) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  return `${Math.round(minutes / 60)}h ago`;
}

function render(state) {
  if (!state) return;
  if (state.version) el('version').textContent = state.version;
  const connected = Boolean(state.connected);
  const card = el('statusCard');
  card.classList.toggle('offline', !connected);
  el('statusIcon').textContent = connected ? '▰' : '!';
  if (connected) {
    setChip('on', 'Shield on');
    el('statusTitle').textContent = 'Connected to your local bot';
    el('statusDetail').textContent = `Synced ${timeAgo(state.lastSync)} · localhost only, zero telemetry.`;
  } else {
    setChip('offline', 'Bot offline');
    el('statusTitle').textContent = 'Local bot is offline';
    el('statusDetail').textContent = state.lastError || 'Start Matrix Protector to sync settings. Built-in ad blocking and guard scripts stay active.';
  }
  if (Number.isFinite(state.blocklistCount)) el('blockCount').textContent = String(state.blocklistCount);
  if (Number.isFinite(state.allowlistCount)) el('allowCount').textContent = String(state.allowlistCount);
  if (Number.isFinite(state.builtinCount)) el('builtinCount').textContent = String(state.builtinCount);

  const settings = state.settings || {};
  for (const input of toggles) {
    input.checked = settings[input.dataset.key] !== false;
    input.disabled = busy || !connected;
    input.closest('.toggle-row').classList.toggle('disabled', !connected || busy);
  }
  const errorText = el('errorText');
  if (state.error) {
    errorText.hidden = false;
    errorText.textContent = state.error;
  } else {
    errorText.hidden = true;
    errorText.textContent = '';
  }
}

async function refresh(showSpinner = true) {
  if (busy) return;
  busy = true;
  if (showSpinner) el('refreshBtn').classList.add('spin');
  setChip('loading', 'Syncing');
  for (const input of toggles) input.disabled = true;
  const state = await send({ type: 'mp:refresh' });
  busy = false;
  el('refreshBtn').classList.remove('spin');
  if (state && state.error) {
    render({ ...state, connected: false, error: state.error });
    return;
  }
  render(state);
}

async function changeSetting(input) {
  if (busy) return;
  const key = input.dataset.key;
  const value = input.checked;
  busy = true;
  for (const item of toggles) item.disabled = true;
  const result = await send({ type: 'mp:setSetting', key, value });
  busy = false;
  if (result && result.error) {
    input.checked = !value;
    render({ ...result, connected: result.connected !== false, error: result.error });
    return;
  }
  render(result);
}

for (const input of toggles) {
  input.addEventListener('change', () => changeSetting(input));
}
el('refreshBtn').addEventListener('click', () => refresh(true));
el('dashboardBtn').addEventListener('click', () => {
  window.open(DASHBOARD_URL, '_blank', 'noopener');
  window.close();
});

(async () => {
  const state = await send({ type: 'mp:getPopupState' });
  if (state && state.error) {
    render({ ...state, connected: false, error: state.error });
  } else {
    render(state);
  }
})();
