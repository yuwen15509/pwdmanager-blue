/**
 * 本地持久化存储层（仅存储密文封包与非敏感界面偏好）
 */

const DB_NAME = 'VaultBoxOfflineDB';
const DB_VERSION = 1;
const STORE_NAME = 'vault_store';
const VAULT_KEY = 'primary_envelope';
const PREFS_KEY = 'vaultbox_prefs_v2';

export const DEFAULT_PREFS = {
  lockOnBackground: true,
  lockTimeoutSec: 180,
  clipTimeoutSec: 20,
  theme: 'system',
  wallpaper: 'rose', // 'rose' | 'night' | 'costume' | 'minimal'
  autoBiometric: true,
  lastBackupAt: 0,
  dirtySinceBackup: false
};

function openDatabase() {
  return new Promise((resolve, reject) => {
    const req = window.indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('无法打开本地加密数据库'));
  });
}

export async function requestPersistentStorage() {
  try {
    if (navigator.storage && typeof navigator.storage.persist === 'function') {
      return await navigator.storage.persist();
    }
  } catch {
    // ignore
  }
  return false;
}

export async function loadEncryptedEnvelope() {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const req = store.get(VAULT_KEY);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error || new Error('读取本地加密库失败'));
    tx.oncomplete = () => db.close();
  });
}

export async function saveEncryptedEnvelope(envelope) {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const req = store.put(envelope, VAULT_KEY);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error || new Error('写入本地加密库失败'));
    tx.oncomplete = () => db.close();
  });
}

export async function wipeEncryptedEnvelope() {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const req = store.delete(VAULT_KEY);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error || new Error('清除本地加密库失败'));
    tx.oncomplete = () => db.close();
  });
}

export function loadPrefs() {
  try {
    const raw = window.localStorage.getItem(PREFS_KEY);
    if (!raw) return { ...DEFAULT_PREFS };
    return { ...DEFAULT_PREFS, ...JSON.parse(raw) };
  } catch {
    return { ...DEFAULT_PREFS };
  }
}

export function savePrefs(prefs) {
  try {
    window.localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
  } catch {
    // ignore
  }
}

export function clearPrefs() {
  try {
    window.localStorage.removeItem(PREFS_KEY);
  } catch {
    // ignore
  }
}

export function formatBackupFilename() {
  const now = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}`;
  return `password-vault-backup-${stamp}.vault`;
}

export function exportEnvelopeFile(envelope) {
  const filename = formatBackupFilename();
  const jsonText = JSON.stringify(envelope, null, 2);

  if (window.AndroidVaultBridge && typeof window.AndroidVaultBridge.exportBackup === 'function') {
    window.AndroidVaultBridge.exportBackup(filename, jsonText);
    return { filename, viaNative: true };
  }

  const blob = new Blob([jsonText], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 5000);
  return { filename, viaNative: false };
}
