/* Ex Libris — IndexedDB Storage & Encrypted GitHub Cloud Sync (Credits Roll architecture)
   Stores encrypted library state in sync/library.bin + sync/keys.bin + sync/index.json inside
   your own GitHub repository using Web Crypto (PBKDF2 + AES-GCM-256). Zero third-party servers. */
(function (global) {
  'use strict';

  const DB_NAME = 'ex_libris_db_v1';
  const DB_STORE = 'kv';
  const DB_KEY = 'library_state';
  const LS_KEY = 'ex_libris_sjnift_v2';
  const SYNC_CFG_KEY = 'ex_libris_sync_cfg_v1'; // { repo, keyB64, saltB64, at, n, autoSync }
  const SYNC_PUB_KEY = 'ex_libris_sync_pub_v1'; // { repo, token }
  const SYNC_DIR = 'sync/';
  const PBKDF2_ITER = 300000;

  /* ---------- IndexedDB helpers ---------- */
  function openDB() {
    return new Promise((resolve, reject) => {
      if (!('indexedDB' in global)) return resolve(null);
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(DB_STORE)) db.createObjectStore(DB_STORE);
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function idbGet(key) {
    try {
      const db = await openDB();
      if (!db) return null;
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(DB_STORE, 'readonly');
        const req = tx.objectStore(DB_STORE).get(key);
        req.onsuccess = () => resolve(req.result ?? null);
        req.onerror = () => reject(req.error);
      });
    } catch { return null; }
  }

  async function idbSet(key, val) {
    try {
      const db = await openDB();
      if (!db) return false;
      await new Promise((resolve, reject) => {
        const tx = db.transaction(DB_STORE, 'readwrite');
        tx.objectStore(DB_STORE).put(val, key);
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => reject(tx.error);
      });
      return true;
    } catch { return false; }
  }

  /* ---------- Web Crypto (PBKDF2 + AES-GCM + optional gzip) ---------- */
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin);
  }

  function b64ToBytes(b64) {
    const bin = atob(String(b64 || '').replace(/\s/g, ''));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function gzip(bytes, dir) {
    const stream = dir === 'in' ? new CompressionStream('gzip') : new DecompressionStream('gzip');
    return new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(stream)).arrayBuffer());
  }

  async function deriveKey(password, saltB64) {
    const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt: b64ToBytes(saltB64), iterations: PBKDF2_ITER },
      base,
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );
  }

  const importKey = (b64) => crypto.subtle.importKey('raw', b64ToBytes(b64), 'AES-GCM', true, ['encrypt', 'decrypt']);
  const exportKey = async (key) => bytesToB64(new Uint8Array(await crypto.subtle.exportKey('raw', key)));

  async function seal(key, obj) {
    let body = enc.encode(JSON.stringify(obj));
    let kind = 1;
    if (typeof CompressionStream === 'function') {
      body = await gzip(body, 'in');
      kind = 2;
    }
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, body));
    const out = new Uint8Array(13 + ct.length);
    out[0] = kind;
    out.set(iv, 1);
    out.set(ct, 13);
    return out;
  }

  async function unseal(key, bytes) {
    const kind = bytes[0];
    let body = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(1, 13) }, key, bytes.subarray(13)));
    if (kind === 2) {
      if (typeof DecompressionStream !== 'function') throw new Error('Browser too old to decompress cloud sync.');
      body = await gzip(body, 'out');
    }
    return JSON.parse(dec.decode(body));
  }

  /* ---------- GitHub API helpers ---------- */
  function defaultRepo() {
    const h = location.hostname;
    const parts = location.pathname.split('/').filter(Boolean);
    if (h.endsWith('.github.io') && parts.length >= 1) {
      return `${h.replace('.github.io', '')}/${parts[0]}`;
    }
    return 'sjnift/bookshelf';
  }

  function loadCfg() {
    try { return JSON.parse(localStorage.getItem(SYNC_CFG_KEY) || 'null'); } catch { return null; }
  }
  function saveCfg(cfg) {
    if (cfg) localStorage.setItem(SYNC_CFG_KEY, JSON.stringify(cfg));
    else localStorage.removeItem(SYNC_CFG_KEY);
  }
  function loadPub() {
    try { return JSON.parse(localStorage.getItem(SYNC_PUB_KEY) || 'null'); } catch { return null; }
  }
  function savePub(pub) {
    if (pub) localStorage.setItem(SYNC_PUB_KEY, JSON.stringify(pub));
    else localStorage.removeItem(SYNC_PUB_KEY);
  }

  async function ghReq(repo, token, path, opts = {}) {
    const res = await fetch(`https://api.github.com/repos/${repo}${path}`, {
      ...opts,
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github+json',
        ...(opts.body ? { 'Content-Type': 'application/json' } : {})
      }
    });
    if (res.status === 401) throw new Error('GitHub token rejected or expired. Paste a fresh Contents: Read & Write token.');
    if (res.status === 403) throw new Error('GitHub token lacks Contents: Read and write permission on this repo.');
    if (res.status === 404) throw new Error(`Repository "${repo}" not found for this token.`);
    if (!res.ok) throw new Error(`GitHub API error (${res.status}).`);
    return res.status === 204 ? null : res.json();
  }

  async function commitMultiFiles(repo, token, filesMap, message) {
    const repoInfo = await ghReq(repo, token, '');
    const branch = repoInfo.default_branch || 'main';
    const ref = await ghReq(repo, token, `/git/ref/heads/${branch}?t=${Date.now()}`);
    const headSha = ref.object.sha;
    const headCommit = await ghReq(repo, token, `/git/commits/${headSha}`);
    const baseTree = headCommit.tree.sha;

    const treeEntries = [];
    for (const [path, bytes] of Object.entries(filesMap)) {
      const blob = await ghReq(repo, token, '/git/blobs', {
        method: 'POST',
        body: JSON.stringify({ content: bytesToB64(bytes), encoding: 'base64' })
      });
      treeEntries.push({ path, mode: '100644', type: 'blob', sha: blob.sha });
    }

    const newTree = await ghReq(repo, token, '/git/trees', {
      method: 'POST',
      body: JSON.stringify({ base_tree: baseTree, tree: treeEntries })
    });

    const newCommit = await ghReq(repo, token, '/git/commits', {
      method: 'POST',
      body: JSON.stringify({ message, tree: newTree.sha, parents: [headSha] })
    });

    await ghReq(repo, token, `/git/refs/heads/${branch}`, {
      method: 'PATCH',
      body: JSON.stringify({ sha: newCommit.sha })
    });
    return newCommit.sha;
  }

  async function fetchSyncFile(name, repo, token) {
    // Prefer GitHub API when token is available (instant, bypasses Pages CDN cache)
    if (token && repo) {
      try {
        const res = await fetch(`https://api.github.com/repos/${repo}/contents/${SYNC_DIR}${name}?t=${Date.now()}`, {
          headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github.raw+json' }
        });
        if (res.status === 404) return null;
        if (res.ok) return name.endsWith('.json') ? res.json() : new Uint8Array(await res.arrayBuffer());
      } catch {}
    }
    // Public GitHub Pages fetch (works on new devices before token is decrypted!)
    const res = await fetch(`${SYNC_DIR}${name}?t=${Date.now()}`, { cache: 'no-store' });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`Could not read ${name} (${res.status}).`);
    return name.endsWith('.json') ? res.json() : new Uint8Array(await res.arrayBuffer());
  }

  /* ---------- Controller ---------- */
  const ExSync = {
    status: 'idle', // 'idle' | 'syncing' | 'synced' | 'error' | 'unconfigured'
    lastNote: '',
    _timer: null,
    _busy: false,
    _listeners: [],
    _getState: null,
    _applyState: null,

    defaultRepo,
    getConfig: loadCfg,
    getPub: loadPub,

    onStatus(fn) { this._listeners.push(fn); },
    _emit(status, note) {
      this.status = status;
      if (note !== undefined) this.lastNote = note;
      this._listeners.forEach(fn => { try { fn(this.status, this.lastNote); } catch {} });
    },

    init(getStateFn, applyStateFn) {
      this._getState = getStateFn;
      this._applyState = applyStateFn;
      const cfg = loadCfg();
      this._emit(cfg ? 'synced' : 'unconfigured', cfg ? `Connected to ${cfg.repo}` : 'Not connected');

      if (cfg && /^https?:$/.test(location.protocol)) {
        // Pull latest on load and when returning to tab
        this.pull(true).catch(() => {});
        document.addEventListener('visibilitychange', () => {
          if (document.visibilityState === 'visible' && loadCfg()) {
            this.pull(true).catch(() => {});
          }
        });
      }
    },

    /* Save to IndexedDB (+ lightweight localStorage fallback) and queue cloud push */
    async persistLocal(payload) {
      let ok = await idbSet(DB_KEY, payload);
      try {
        localStorage.setItem(LS_KEY, JSON.stringify(payload));
        ok = true;
      } catch (e) {
        // If localStorage hits ~5MB cap due to uploaded cover photos, IndexedDB still holds it safely!
        if (!ok) {
          this._emit('error', 'Browser storage full—remove some uploaded cover photos or enable Cloud Sync.');
          return false;
        }
      }
      this.schedulePush();
      return true;
    },

    async loadLocal() {
      const fromIdb = await idbGet(DB_KEY);
      if (fromIdb && Array.isArray(fromIdb.books)) return fromIdb;
      try {
        const fromLs = JSON.parse(localStorage.getItem(LS_KEY) || 'null');
        if (fromLs && Array.isArray(fromLs.books)) {
          idbSet(DB_KEY, fromLs); // migrate silently to IndexedDB
          return fromLs;
        }
      } catch {}
      return null;
    },

    schedulePush() {
      const cfg = loadCfg();
      const pub = loadPub();
      if (!cfg || !pub || !pub.token || cfg.autoSync === false) return;
      clearTimeout(this._timer);
      this._timer = setTimeout(() => { this.push(true).catch(() => {}); }, 2500);
    },

    /* First-time setup: encrypt library + token and push to GitHub repo */
    async setupCloud({ repo, token, password }) {
      repo = (repo || defaultRepo()).trim().replace(/^https?:\/\/github\.com\//, '').replace(/\/$/, '');
      token = (token || '').trim();
      password = String(password || '');
      if (!repo.includes('/')) throw new Error('Enter repo as username/repo (e.g. sjnift/bookshelf).');
      if (!token) throw new Error('Paste a GitHub fine-grained token with Contents: Read & Write.');
      if (password.length < 8) throw new Error('Use a sync password of at least 8 characters.');

      this._emit('syncing', 'Encrypting and pushing to GitHub…');
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const saltB64 = bytesToB64(salt);
      const key = await deriveKey(password, saltB64);
      const keyB64 = await exportKey(key);

      saveCfg({ repo, keyB64, saltB64, at: 0, n: 0, autoSync: true });
      savePub({ repo, token });

      await this.push(false);
      return true;
    },

    /* Unlock on phone / second device using ONLY the sync password */
    async unlockCloud({ repo, password }) {
      repo = (repo || defaultRepo()).trim().replace(/^https?:\/\/github\.com\//, '').replace(/\/$/, '');
      password = String(password || '');
      if (!password) throw new Error('Enter your sync password.');

      this._emit('syncing', 'Checking cloud library…');
      const idx = await fetchSyncFile('index.json', repo, null);
      if (!idx || !idx.salt) throw new Error('No cloud sync found on this site yet. Set it up on your first device first.');

      const key = await deriveKey(password, idx.salt);
      const libBytes = await fetchSyncFile('library.bin', repo, null);
      if (!libBytes) throw new Error('Cloud library file missing.');

      let libData;
      try {
        libData = await unseal(key, libBytes);
      } catch {
        this._emit('error', 'Wrong password.');
        throw new Error('Wrong sync password.');
      }

      // Also decrypt stored GitHub token so this device can push edits too!
      let token = '';
      try {
        const keyBytes = await fetchSyncFile('keys.bin', repo, null);
        if (keyBytes) {
          const keysObj = await unseal(key, keyBytes);
          token = keysObj.token || '';
        }
      } catch {}

      const keyB64 = await exportKey(key);
      saveCfg({ repo, keyB64, saltB64: idx.salt, at: idx.at || Date.now(), n: idx.n || 1, autoSync: true });
      if (token) savePub({ repo, token });

      await idbSet(DB_KEY, libData);
      try { localStorage.setItem(LS_KEY, JSON.stringify(libData)); } catch {}
      if (this._applyState) this._applyState(libData);
      this._emit('synced', `Unlocked · ${libData.books.length} books synced`);
      return libData;
    },

    async push(silent = false) {
      if (this._busy) return;
      const cfg = loadCfg();
      const pub = loadPub();
      if (!cfg || !pub || !pub.token) {
        if (!silent) throw new Error('Cloud Sync is not configured on this device.');
        return;
      }
      this._busy = true;
      this._emit('syncing', 'Syncing to GitHub…');
      try {
        const key = await importKey(cfg.keyB64);
        const payload = this._getState ? this._getState() : await this.loadLocal();
        const now = Date.now();
        const nextN = (cfg.n || 0) + 1;
        const device = document.querySelector('.tabbar') ? 'phone' : 'desktop';

        const idx = {
          v: 1,
          n: nextN,
          at: now,
          device,
          books: (payload.books || []).length,
          salt: cfg.saltB64
        };
        const libBin = await seal(key, payload);
        const keysBin = await seal(key, { token: pub.token });

        await commitMultiFiles(cfg.repo, pub.token, {
          [SYNC_DIR + 'index.json']: enc.encode(JSON.stringify(idx, null, 2)),
          [SYNC_DIR + 'library.bin']: libBin,
          [SYNC_DIR + 'keys.bin']: keysBin
        }, `Sync library from ${device} (${idx.books} books)`);

        cfg.at = now;
        cfg.n = nextN;
        saveCfg(cfg);
        const tStr = new Date(now).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        this._emit('synced', `Synced at ${tStr}`);
      } catch (e) {
        this._emit('error', e.message || 'Sync failed');
        if (!silent) throw e;
      } finally {
        this._busy = false;
      }
    },

    async pull(silent = false) {
      if (this._busy) return false;
      const cfg = loadCfg();
      if (!cfg) return false;
      const pub = loadPub();
      this._busy = true;
      if (!silent) this._emit('syncing', 'Checking for updates…');
      try {
        const idx = await fetchSyncFile('index.json', cfg.repo, pub?.token || null);
        if (!idx) {
          this._emit('synced', 'No remote sync yet');
          return false;
        }
        if ((idx.n || 0) <= (cfg.n || 0) && (idx.at || 0) <= (cfg.at || 0)) {
          const tStr = cfg.at ? new Date(cfg.at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : 'now';
          this._emit('synced', `Up to date (${tStr})`);
          return false;
        }
        const key = await importKey(cfg.keyB64);
        const libBytes = await fetchSyncFile('library.bin', cfg.repo, pub?.token || null);
        if (!libBytes) return false;
        const libData = await unseal(key, libBytes);

        // Refresh token if rotated
        try {
          const keyBytes = await fetchSyncFile('keys.bin', cfg.repo, pub?.token || null);
          if (keyBytes) {
            const kObj = await unseal(key, keyBytes);
            if (kObj.token) savePub({ repo: cfg.repo, token: kObj.token });
          }
        } catch {}

        cfg.at = idx.at || Date.now();
        cfg.n = idx.n || (cfg.n || 0) + 1;
        saveCfg(cfg);

        await idbSet(DB_KEY, libData);
        try { localStorage.setItem(LS_KEY, JSON.stringify(libData)); } catch {}
        if (this._applyState) this._applyState(libData);
        this._emit('synced', `Pulled update from ${idx.device || 'cloud'}`);
        return true;
      } catch (e) {
        if (!silent) this._emit('error', e.message || 'Pull failed');
        if (!silent) throw e;
        return false;
      } finally {
        this._busy = false;
      }
    },

    /* Publish current state directly to public books.js on GitHub so visitors also see updates */
    async publishPublicBooksJs() {
      const cfg = loadCfg();
      const pub = loadPub();
      if (!cfg || !pub || !pub.token) throw new Error('Connect Cloud Sync with a GitHub token first.');
      this._emit('syncing', 'Publishing public books.js…');
      const payload = this._getState ? this._getState() : await this.loadLocal();
      const jsText = `// Ex Libris library data (published ${new Date().toISOString()})\nwindow.EX_LIBRIS_INITIAL = ${JSON.stringify({ shelves: payload.shelves, books: payload.books }, null, 2)};\n`;
      await commitMultiFiles(cfg.repo, pub.token, { 'books.js': enc.encode(jsText) }, `Publish books.js (${payload.books.length} books)`);
      this._emit('synced', 'Published public books.js');
      return true;
    },

    downloadBooksJs() {
      const payload = this._getState ? this._getState() : null;
      if (!payload) return;
      const jsText = `// Ex Libris library data (exported ${new Date().toISOString()})\nwindow.EX_LIBRIS_INITIAL = ${JSON.stringify({ shelves: payload.shelves, books: payload.books }, null, 2)};\n`;
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([jsText], { type: 'application/javascript' }));
      a.download = 'books.js';
      a.click();
    },

    disconnect() {
      clearTimeout(this._timer);
      saveCfg(null);
      savePub(null);
      this._emit('unconfigured', 'Disconnected from cloud');
    }
  };

  global.ExSync = ExSync;
})(window);
