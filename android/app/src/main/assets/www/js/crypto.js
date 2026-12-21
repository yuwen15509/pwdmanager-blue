/**
 * 密匣加密引擎（零外部依赖，基于浏览器/WebView 原生硬件级 Web Crypto API）
 *
 * 安全设计：
 * 1. 密钥派生：PBKDF2-HMAC-SHA256，默认 600,000 次迭代（OWASP 2023+ 推荐标准），每次建库/换密码使用全新 16 字节 CSPRNG 随机盐。
 * 2. 数据加密：AES-256-GCM 认证加密，每次保存均使用全新 12 字节随机 IV（绝不复用 IV），并绑定格式元信息作为 AAD 防止参数降级篡改。
 * 3. 长度隐藏：明文在加密前按 4KB 块边界填充（带 4 字节大端长度头），防止外部通过密文体积推测密码条目数量。
 * 4. 全库加密：软件名、账号、密码、备注、分类全部统一密文存储，本地数据库不暴露任何明文字段。
 */

export const VAULT_FORMAT = 'vaultbox-v1';
export const DEFAULT_ITERATIONS = 600000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const PADDING_BLOCK_SIZE = 4096;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function isWebCryptoAvailable() {
  return Boolean(
    typeof window !== 'undefined' &&
    window.isSecureContext &&
    window.crypto &&
    window.crypto.subtle &&
    typeof window.crypto.getRandomValues === 'function'
  );
}

export function randomBytes(length) {
  const buf = new Uint8Array(length);
  window.crypto.getRandomValues(buf);
  return buf;
}

export function bytesToBase64(bytes) {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function buildAad(format, iterations, saltB64) {
  return encoder.encode(`${format}|PBKDF2-SHA256|${iterations}|AES-256-GCM|${saltB64}`);
}

/**
 * 将 UTF-8 明文填充到 4KB 的整数倍（前 4 字节为明文真实长度，其余用随机字节填充）
 */
function padPlaintext(plainBytes) {
  const headerLen = 4;
  const totalMin = headerLen + plainBytes.length;
  const paddedLen = Math.ceil(totalMin / PADDING_BLOCK_SIZE) * PADDING_BLOCK_SIZE;
  const padded = new Uint8Array(paddedLen);

  // 先用随机字节填充尾部，避免固定模式泄露
  const padLen = paddedLen - totalMin;
  if (padLen > 0) {
    padded.set(randomBytes(padLen), totalMin);
  }

  const view = new DataView(padded.buffer);
  view.setUint32(0, plainBytes.length, false);
  padded.set(plainBytes, headerLen);
  return padded;
}

function unpadPlaintext(paddedBytes) {
  if (paddedBytes.length < 4) {
    throw new Error('密文数据格式损坏');
  }
  const view = new DataView(paddedBytes.buffer, paddedBytes.byteOffset, paddedBytes.byteLength);
  const realLen = view.getUint32(0, false);
  if (realLen > paddedBytes.length - 4) {
    throw new Error('密文长度校验失败');
  }
  return paddedBytes.subarray(4, 4 + realLen);
}

/**
 * 从主密码与盐派生不可导出的 AES-256-GCM CryptoKey（extractable = false）
 */
export async function deriveKey(password, saltBytes, iterations = DEFAULT_ITERATIONS) {
  if (!password || typeof password !== 'string') {
    throw new Error('主密码不能为空');
  }
  const keyMaterial = await window.crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return window.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations,
      hash: 'SHA-256'
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false, // 不可导出原始密钥字节
    ['encrypt', 'decrypt']
  );
}

/**
 * 使用已有派生密钥加密整个密码库对象，生成新的加密封包（每次生成全新随机 IV）
 */
export async function encryptVaultWithKey(vaultData, cryptoKey, saltB64, iterations = DEFAULT_ITERATIONS) {
  const iv = randomBytes(IV_BYTES);
  const plainBytes = encoder.encode(JSON.stringify(vaultData));
  const padded = padPlaintext(plainBytes);
  const aad = buildAad(VAULT_FORMAT, iterations, saltB64);

  const cipherBuffer = await window.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: aad,
      tagLength: 128
    },
    cryptoKey,
    padded
  );

  // 尽量清理临时缓冲区
  plainBytes.fill(0);
  padded.fill(0);

  return {
    format: VAULT_FORMAT,
    kdf: 'PBKDF2-SHA256',
    iterations,
    cipher: 'AES-256-GCM',
    salt: saltB64,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(cipherBuffer)),
    savedAt: Date.now()
  };
}

/**
 * 首次建库或修改主密码时：生成全新随机盐、派生密钥并加密
 */
export async function createEncryptedEnvelope(vaultData, password, iterations = DEFAULT_ITERATIONS) {
  const saltBytes = randomBytes(SALT_BYTES);
  const saltB64 = bytesToBase64(saltBytes);
  const key = await deriveKey(password, saltBytes, iterations);
  const envelope = await encryptVaultWithKey(vaultData, key, saltB64, iterations);
  return { envelope, key, saltB64, iterations };
}

/**
 * 校验并解密加密封包，返回明文对象及可复用的派生密钥
 */
export async function decryptEnvelope(envelope, password) {
  validateEnvelopeStructure(envelope);

  const saltBytes = base64ToBytes(envelope.salt);
  const ivBytes = base64ToBytes(envelope.iv);
  const cipherBytes = base64ToBytes(envelope.ciphertext);
  const iterations = envelope.iterations;

  const key = await deriveKey(password, saltBytes, iterations);
  const aad = buildAad(envelope.format, iterations, envelope.salt);

  let decryptedBuffer;
  try {
    decryptedBuffer = await window.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: ivBytes,
        additionalData: aad,
        tagLength: 128
      },
      key,
      cipherBytes
    );
  } catch {
    throw new Error('主密码错误或数据已被篡改');
  }

  const paddedBytes = new Uint8Array(decryptedBuffer);
  const plainBytes = unpadPlaintext(paddedBytes);
  const jsonStr = decoder.decode(plainBytes);
  paddedBytes.fill(0);

  const vaultData = JSON.parse(jsonStr);
  if (!vaultData || !Array.isArray(vaultData.entries)) {
    throw new Error('密匣内部结构无效');
  }

  return {
    vaultData,
    key,
    saltB64: envelope.salt,
    iterations
  };
}

export function validateEnvelopeStructure(envelope) {
  if (!envelope || typeof envelope !== 'object') {
    throw new Error('无效的备份或密匣文件');
  }
  if (envelope.format !== VAULT_FORMAT) {
    throw new Error('不支持的密匣格式版本');
  }
  if (
    typeof envelope.iterations !== 'number' ||
    envelope.iterations < 100000 ||
    envelope.iterations > 5000000
  ) {
    throw new Error('加密参数异常，拒绝解密');
  }
  if (
    typeof envelope.salt !== 'string' ||
    typeof envelope.iv !== 'string' ||
    typeof envelope.ciphertext !== 'string'
  ) {
    throw new Error('密匣关键加密字段缺失');
  }
}

/**
 * 使用无偏拒绝采样（Rejection Sampling）生成加密级随机密码
 */
export function generateStrongPassword(options = {}) {
  const {
    length = 16,
    upper = true,
    lower = true,
    digits = true,
    symbols = true,
    excludeAmbiguous = true
  } = options;

  let upperChars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  let lowerChars = 'abcdefghijklmnopqrstuvwxyz';
  let digitChars = '0123456789';
  const symbolChars = '!@#$%^&*()-_=+[]{}';

  if (excludeAmbiguous) {
    upperChars = upperChars.replace(/[IO]/g, '');
    lowerChars = lowerChars.replace(/[lo]/g, '');
    digitChars = digitChars.replace(/[01]/g, '');
  }

  const pools = [];
  if (upper) pools.push(upperChars);
  if (lower) pools.push(lowerChars);
  if (digits) pools.push(digitChars);
  if (symbols) pools.push(symbolChars);

  if (pools.length === 0) {
    pools.push(lowerChars, digitChars);
  }

  const allChars = pools.join('');
  const targetLen = Math.max(8, Math.min(64, Number(length) || 16));

  const randomIndex = (max) => {
    const limit = Math.floor(0x100000000 / max) * max;
    const arr = new Uint32Array(1);
    while (true) {
      window.crypto.getRandomValues(arr);
      if (arr[0] < limit) {
        return arr[0] % max;
      }
    }
  };

  // 确保每个选中的字符集至少出现 1 次
  const chars = [];
  for (const pool of pools) {
    if (chars.length < targetLen) {
      chars.push(pool[randomIndex(pool.length)]);
    }
  }
  while (chars.length < targetLen) {
    chars.push(allChars[randomIndex(allChars.length)]);
  }

  // Fisher-Yates 洗牌打乱顺序
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }

  return chars.join('');
}

/**
 * 评估密码强度（0~4 级）
 */
export function evaluatePasswordStrength(pwd) {
  if (!pwd) {
    return { score: 0, label: '请输入密码', color: 'weak' };
  }
  let charset = 0;
  if (/[a-z]/.test(pwd)) charset += 26;
  if (/[A-Z]/.test(pwd)) charset += 26;
  if (/[0-9]/.test(pwd)) charset += 10;
  if (/[^a-zA-Z0-9]/.test(pwd)) charset += 32;

  const entropy = pwd.length * Math.log2(Math.max(charset, 1));
  if (pwd.length < 6 || entropy < 32) {
    return { score: 1, label: '较弱：建议增加长度与字符种类', color: 'weak' };
  }
  if (entropy < 52) {
    return { score: 2, label: '中等：可用于一般账号', color: 'medium' };
  }
  if (entropy < 72) {
    return { score: 3, label: '较强：安全性良好', color: 'good' };
  }
  return { score: 4, label: '极强：抗破解能力优秀', color: 'strong' };
}

export function generateEntryId() {
  const bytes = randomBytes(12);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
