(function () {
  'use strict';

  const STORAGE_KEY = 'private_study_vault_key_v1';
  const VAULT_URL = './academy.vault';
  const AAD = new TextEncoder().encode('PSV1');

  const gate = document.getElementById('vaultGate');
  const mount = document.getElementById('appMount');
  const form = document.getElementById('vaultForm');
  const input = document.getElementById('vaultPassInput');
  const eyeBtn = document.getElementById('vaultEyeBtn');
  const rememberBox = document.getElementById('vaultRemember');
  const submitBtn = document.getElementById('vaultUnlockBtn');
  const statusEl = document.getElementById('vaultStatus');

  let cachedBuf = null;

  function setStatus(msg, kind) {
    statusEl.textContent = msg || '';
    statusEl.className = 'vault-status' + (kind ? ' ' + kind : '');
  }

  function setBusy(busy) {
    submitBtn.disabled = busy;
    input.disabled = busy;
    submitBtn.textContent = busy ? 'Unlocking...' : 'Unlock Portal';
  }

  async function loadEncryptedBuffer() {
    if (cachedBuf) return cachedBuf;
    const resp = await fetch(VAULT_URL, { cache: 'no-cache' });
    if (!resp.ok) throw new Error('Unable to load encrypted data (HTTP ' + resp.status + ').');
    cachedBuf = await resp.arrayBuffer();
    return cachedBuf;
  }

  async function gunzipToText(uint8) {
    if (typeof DecompressionStream !== 'function') {
      throw new Error('Please update your browser (Chrome, Edge, or Safari) to open this portal.');
    }
    const stream = new Blob([uint8]).stream().pipeThrough(new DecompressionStream('gzip'));
    return await new Response(stream).text();
  }

  async function decryptPayload(passphrase) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error('Secure HTTPS connection is required for decryption.');
    }
    const buf = await loadEncryptedBuffer();
    const bytes = new Uint8Array(buf);
    if (bytes.length < 56) throw new Error('Encrypted data is incomplete.');
    const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
    if (magic !== 'PSV1') throw new Error('Unrecognized encrypted format.');

    const view = new DataView(buf);
    const iterations = view.getUint32(4, false);
    const salt = bytes.slice(8, 24);
    const iv = bytes.slice(24, 36);
    const ciphertext = bytes.slice(36);

    const enc = new TextEncoder();
    const baseKey = await window.crypto.subtle.importKey(
      'raw',
      enc.encode(passphrase),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    const aesKey = await window.crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: salt, iterations: iterations, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );

    let plainBuf;
    try {
      plainBuf = await window.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv, additionalData: AAD },
        aesKey,
        ciphertext
      );
    } catch (_) {
      throw new Error('Incorrect passphrase. Access denied.');
    }

    const jsonStr = await gunzipToText(new Uint8Array(plainBuf));
    return JSON.parse(jsonStr);
  }

  function mountApp(payload) {
    document.title = payload.title || '30-Day Study Plan';
    mount.innerHTML = payload.html;
    gate.remove();
    mount.classList.remove('vault-hidden');

    const lockBtn = document.getElementById('portalLockBtn');
    if (lockBtn) {
      lockBtn.addEventListener('click', function () {
        try { localStorage.removeItem(STORAGE_KEY); } catch (_) {}
        window.location.reload();
      });
    }

    const script = document.createElement('script');
    script.textContent = payload.js;
    document.body.appendChild(script);
  }

  async function tryUnlock(passphrase, saveIfValid, isAuto) {
    const cleanPass = (passphrase || '').trim();
    if (!cleanPass) {
      setStatus('Please enter your passphrase.', 'error');
      return;
    }
    setBusy(true);
    setStatus(isAuto ? 'Unlocking saved session...' : 'Unlocking...', 'info');
    try {
      const payload = await decryptPayload(cleanPass);
      if (saveIfValid) {
        try { localStorage.setItem(STORAGE_KEY, cleanPass); } catch (_) {}
      } else {
        try { localStorage.removeItem(STORAGE_KEY); } catch (_) {}
      }
      mountApp(payload);
    } catch (err) {
      if (isAuto) {
        try { localStorage.removeItem(STORAGE_KEY); } catch (_) {}
      }
      setBusy(false);
      setStatus(err && err.message ? err.message : 'Unlock failed.', 'error');
      input.focus();
      input.select();
    }
  }

  eyeBtn.addEventListener('click', function () {
    input.type = input.type === 'password' ? 'text' : 'password';
    input.focus();
  });

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    tryUnlock(input.value, rememberBox.checked, false);
  });

  // Auto-unlock if user previously chose "Remember on this device"
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved) {
      input.value = saved;
      tryUnlock(saved, true, true);
    }
  } catch (_) {}
})();
