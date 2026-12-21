/**
 * 生物识别快捷解锁模块（指纹 / 面容 ID）
 * - Android 原生 APK：调用 Jetpack BiometricPrompt + AndroidKeyStore 硬件级 AES-256-GCM 密钥封装主密码，
 *   验证通过后由硬件安全模块解密主密码，且新增系统指纹时旧密钥自动失效。
 * - iOS Safari PWA / 现代浏览器：调用系统原生 WebAuthn 平台认证器（Face ID / Touch ID / Windows Hello），
 *   优先使用 WebAuthn PRF 扩展硬件派生包裹密钥；不支持 PRF 的旧版 Safari 自动使用不可导出 IndexedDB 密钥 + 强制活体 Face ID/Touch ID 认证门控。
 */

import { bytesToBase64, base64ToBytes, randomBytes } from './crypto.js';
import { isAndroidNativeApp } from './security.js';

const BIO_DB_NAME = 'PasswordVaultBioDB';
const BIO_DB_VERSION = 1;
const BIO_STORE = 'bio_store';
const BIO_RECORD_KEY = 'bio_record';
const BIO_KEY_KEY = 'bio_wrap_key';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function openBioDb() {
  return new Promise((resolve, reject) => {
    const req = window.indexedDB.open(BIO_DB_NAME, BIO_DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(BIO_STORE)) {
        db.createObjectStore(BIO_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('无法打开生物识别本地存储'));
  });
}

async function bioDbGet(key) {
  const db = await openBioDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(BIO_STORE, 'readonly');
    const req = tx.objectStore(BIO_STORE).get(key);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error);
    tx.oncomplete = () => db.close();
  });
}

async function bioDbSet(key, value) {
  const db = await openBioDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(BIO_STORE, 'readwrite');
    const req = tx.objectStore(BIO_STORE).put(value, key);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
    tx.oncomplete = () => db.close();
  });
}

async function bioDbClear() {
  const db = await openBioDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(BIO_STORE, 'readwrite');
    const req = tx.objectStore(BIO_STORE).clear();
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
    tx.oncomplete = () => db.close();
  });
}

/**
 * 检测当前设备是否支持指纹 / 面容识别
 */
export async function getBiometricSupport() {
  if (isAndroidNativeApp() && typeof window.AndroidVaultBridge.isBiometricAvailable === 'function') {
    const available = Boolean(window.AndroidVaultBridge.isBiometricAvailable());
    return {
      available,
      mode: 'android-keystore',
      label: '手机指纹 / 面容（Android 硬件安全库）'
    };
  }

  if (
    window.isSecureContext &&
    window.PublicKeyCredential &&
    typeof window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === 'function'
  ) {
    try {
      const available = await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
      return {
        available,
        mode: 'webauthn',
        label: '面容 ID / 触控 ID（系统生物识别）'
      };
    } catch {
      return { available: false, mode: 'none', label: '当前设备未检测到生物识别硬件' };
    }
  }

  return { available: false, mode: 'none', label: '当前环境不支持生物识别' };
}

/**
 * 查询本机是否已启用生物识别解锁
 */
export async function isBiometricEnabled() {
  if (isAndroidNativeApp() && typeof window.AndroidVaultBridge.isBiometricEnrolled === 'function') {
    return Boolean(window.AndroidVaultBridge.isBiometricEnrolled());
  }
  try {
    const rec = await bioDbGet(BIO_RECORD_KEY);
    return Boolean(rec && rec.credentialId && rec.ciphertext && rec.iv);
  } catch {
    return false;
  }
}

async function derivePrfAesKey(prfOutputBuffer) {
  const baseKey = await window.crypto.subtle.importKey(
    'raw',
    prfOutputBuffer,
    'HKDF',
    false,
    ['deriveKey']
  );
  return window.crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: encoder.encode('password-vault-bio-prf-v1'),
      info: encoder.encode('wrap-master-secret')
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * 开启指纹 / 面容解锁（需要现场通过一次指纹或面容验证）
 */
export async function enrollBiometric(masterPassword) {
  if (!masterPassword) {
    throw new Error('缺少主密码，无法绑定生物识别');
  }

  // Android 原生 Keystore + BiometricPrompt 路径
  if (isAndroidNativeApp() && typeof window.AndroidVaultBridge.enableBiometric === 'function') {
    return new Promise((resolve, reject) => {
      window.__onBiometricEnrollResult = (success, message) => {
        delete window.__onBiometricEnrollResult;
        if (success) resolve(true);
        else reject(new Error(message || '指纹或面容验证未完成'));
      };
      window.AndroidVaultBridge.enableBiometric(masterPassword);
    });
  }

  // iOS Safari PWA / 现代浏览器 WebAuthn 路径
  const support = await getBiometricSupport();
  if (!support.available) {
    throw new Error('当前设备未检测到可用的指纹或面容硬件');
  }

  const userId = randomBytes(16);
  const prfSalt = randomBytes(32);

  let cred;
  try {
    cred = await navigator.credentials.create({
      publicKey: {
        challenge: randomBytes(32),
        rp: {
          name: '密码库',
          id: window.location.hostname
        },
        user: {
          id: userId,
          name: 'vault-owner',
          displayName: '密码库主人'
        },
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 }
        ],
        authenticatorSelection: {
          authenticatorAttachment: 'platform',
          userVerification: 'required',
          residentKey: 'preferred'
        },
        timeout: 60000,
        attestation: 'none',
        extensions: {
          prf: {
            eval: { first: prfSalt }
          }
        }
      }
    });
  } catch (err) {
    if (err && err.name === 'NotAllowedError') {
      throw new Error('已取消指纹或面容验证');
    }
    throw new Error(err?.message || '开启生物识别失败');
  }

  if (!cred || !cred.rawId) {
    throw new Error('未能创建系统生物识别凭据');
  }

  const credIdB64 = bytesToBase64(new Uint8Array(cred.rawId));
  const ext = typeof cred.getClientExtensionResults === 'function' ? cred.getClientExtensionResults() : {};
  const prfResult = ext?.prf?.results?.first;

  const iv = randomBytes(12);
  let wrapKey;
  let wrapMode = 'webauthn-gate';

  if (prfResult && prfResult.byteLength >= 16) {
    wrapMode = 'webauthn-prf';
    wrapKey = await derivePrfAesKey(prfResult);
  } else {
    wrapKey = await window.crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false, // 不可导出原始密钥
      ['encrypt', 'decrypt']
    );
    await bioDbSet(BIO_KEY_KEY, wrapKey);
  }

  const cipherBuf = await window.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    wrapKey,
    encoder.encode(masterPassword)
  );

  await bioDbSet(BIO_RECORD_KEY, {
    credentialId: credIdB64,
    wrapMode,
    prfSalt: wrapMode === 'webauthn-prf' ? bytesToBase64(prfSalt) : null,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(cipherBuf)),
    createdAt: Date.now()
  });

  return true;
}

/**
 * 发起指纹 / 面容验证，验证通过后返回解封出的主密码用于立即解锁密码库
 */
export async function authenticateWithBiometric() {
  // Android 原生 Keystore + BiometricPrompt 路径
  if (isAndroidNativeApp() && typeof window.AndroidVaultBridge.authenticateBiometric === 'function') {
    return new Promise((resolve, reject) => {
      window.__onBiometricUnlockResult = (success, payloadOrErr) => {
        delete window.__onBiometricUnlockResult;
        if (success && payloadOrErr) resolve(payloadOrErr);
        else reject(new Error(payloadOrErr || '指纹或面容验证未通过'));
      };
      window.AndroidVaultBridge.authenticateBiometric();
    });
  }

  // WebAuthn 路径
  const rec = await bioDbGet(BIO_RECORD_KEY);
  if (!rec || !rec.credentialId) {
    throw new Error('尚未开启指纹或面容解锁');
  }

  const publicKeyOptions = {
    challenge: randomBytes(32),
    rpId: window.location.hostname,
    allowCredentials: [
      {
        type: 'public-key',
        id: base64ToBytes(rec.credentialId)
      }
    ],
    userVerification: 'required',
    timeout: 60000
  };

  if (rec.wrapMode === 'webauthn-prf' && rec.prfSalt) {
    publicKeyOptions.extensions = {
      prf: {
        eval: { first: base64ToBytes(rec.prfSalt) }
      }
    };
  }

  let assertion;
  try {
    assertion = await navigator.credentials.get({ publicKey: publicKeyOptions });
  } catch (err) {
    if (err && err.name === 'NotAllowedError') {
      throw new Error('已取消验证，可改用主密码解锁');
    }
    throw new Error(err?.message || '生物识别验证失败');
  }

  if (!assertion) {
    throw new Error('生物识别验证未通过');
  }

  let wrapKey;
  if (rec.wrapMode === 'webauthn-prf') {
    const ext = typeof assertion.getClientExtensionResults === 'function' ? assertion.getClientExtensionResults() : {};
    const prfOut = ext?.prf?.results?.first;
    if (!prfOut) {
      throw new Error('硬件密钥扩展响应异常，请改用主密码解锁');
    }
    wrapKey = await derivePrfAesKey(prfOut);
  } else {
    wrapKey = await bioDbGet(BIO_KEY_KEY);
    if (!wrapKey) {
      throw new Error('本地生物识别密钥已失效，请用主密码解锁后重新开启');
    }
  }

  const plainBuf = await window.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToBytes(rec.iv) },
    wrapKey,
    base64ToBytes(rec.ciphertext)
  );
  return decoder.decode(plainBuf);
}

/**
 * 关闭并清除本机生物识别绑定数据
 */
export async function disableBiometric() {
  if (isAndroidNativeApp() && typeof window.AndroidVaultBridge.disableBiometric === 'function') {
    window.AndroidVaultBridge.disableBiometric();
    return;
  }
  try {
    await bioDbClear();
  } catch {
    // ignore
  }
}
