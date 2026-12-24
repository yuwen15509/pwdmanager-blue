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
  wallpaper: 'glam', // 'glam' | 'kunning' | 'night' | 'rose' | 'costume' | 'minimal'
  bgClarity: 'clear', // 'clear' | 'soft' | 'deep'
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
  // 使用 .vault.json 后缀：内容仍是 100% AES-256-GCM 密文，同时确保 iOS“文件”、隔空投送、微信等全部正常识别不置灰
  return `密码库备份-${stamp}.vault.json`;
}

/**
 * 一键导出加密密码文件：
 * 1. Android 原生 APK：唤起系统保存界面（SAF）
 * 2. iOS / 移动端浏览器：优先唤起原生系统分享面板（可直接“存储到文件”或“隔空投送”到新手机）
 * 3. 桌面浏览器：直接触发标准文件下载
 */
export async function exportEnvelopeFile(envelope) {
  const filename = formatBackupFilename();
  const jsonText = JSON.stringify(envelope, null, 2);

  if (window.AndroidVaultBridge && typeof window.AndroidVaultBridge.exportBackup === 'function') {
    window.AndroidVaultBridge.exportBackup(filename, jsonText);
    return { filename, mode: 'android-native', cancelled: false };
  }

  // iOS / 移动端优先使用系统原生文件分享面板（支持一键“存储到文件”或 AirDrop 传给新手机）
  const isTouchDevice = /iPhone|iPad|iPod|Android/i.test(navigator.userAgent || '');
  if (isTouchDevice && typeof File === 'function' && navigator.share && navigator.canShare) {
    try {
      const shareFile = new File([jsonText], filename, { type: 'application/json' });
      if (navigator.canShare({ files: [shareFile] })) {
        await navigator.share({
          files: [shareFile],
          title: '密码库加密备份'
        });
        return { filename, mode: 'web-share', cancelled: false };
      }
    } catch (err) {
      if (err && err.name === 'AbortError') {
        return { filename, mode: 'web-share', cancelled: true };
      }
      // 其他错误降级为浏览器下载
    }
  }

  const blob = new Blob([jsonText], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 5000);
  return { filename, mode: 'download', cancelled: false };
}
