/**
 * 防泄露安全守护模块：
 * 1. 切后台/失焦自动遮罩与锁定，防止系统多任务截图缓存密码界面
 * 2. 无操作超时自动锁定并清空内存中的明文数据
 * 3. 密码复制到剪贴板后倒计时自动覆盖清空；在 Android 原生壳下自动设置 EXTRA_IS_SENSITIVE 标记隐藏剪贴板预览
 * 4. 输错主密码渐进冷却，防旁人快速试错
 */

export function isAndroidNativeApp() {
  return Boolean(typeof window !== 'undefined' && window.AndroidVaultBridge);
}

export function getNativeSecurityCapabilities() {
  if (!isAndroidNativeApp()) {
    return {
      isAndroidNative: false,
      flagSecure: false,
      noInternetPermission: false,
      sensitiveClipboard: false,
      allowBackupDisabled: false
    };
  }
  try {
    if (typeof window.AndroidVaultBridge.getSecurityInfo === 'function') {
      const parsed = JSON.parse(window.AndroidVaultBridge.getSecurityInfo());
      return {
        isAndroidNative: true,
        flagSecure: Boolean(parsed.flagSecure),
        noInternetPermission: Boolean(parsed.noInternetPermission),
        sensitiveClipboard: Boolean(parsed.sensitiveClipboard),
        allowBackupDisabled: Boolean(parsed.allowBackupDisabled)
      };
    }
  } catch {
    // fallback
  }
  return {
    isAndroidNative: true,
    flagSecure: true,
    noInternetPermission: true,
    sensitiveClipboard: true,
    allowBackupDisabled: true
  };
}

async function writeClipboardText(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // 某些 WebView 或失焦情况下降级到 execCommand
    }
  }

  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.top = '-9999px';
  ta.style.left = '-9999px';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  ta.setSelectionRange(0, text.length);
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  document.body.removeChild(ta);
  return ok;
}

export class ClipboardGuard {
  constructor(onTick, onCleared) {
    this.onTick = onTick;
    this.onCleared = onCleared;
    this.timerId = null;
    this.remainingSec = 0;
  }

  async copyPlain(text) {
    if (isAndroidNativeApp() && typeof window.AndroidVaultBridge.copyPlain === 'function') {
      window.AndroidVaultBridge.copyPlain(text);
      return true;
    }
    return writeClipboardText(text);
  }

  async copySecret(text, clearAfterSec = 20) {
    this.stopTimer();
    let ok = false;
    if (isAndroidNativeApp() && typeof window.AndroidVaultBridge.copySensitive === 'function') {
      window.AndroidVaultBridge.copySensitive(text, Math.max(0, Number(clearAfterSec) || 0));
      ok = true;
    } else {
      ok = await writeClipboardText(text);
    }

    if (!ok) return false;

    const seconds = Math.max(0, Number(clearAfterSec) || 0);
    if (seconds > 0) {
      this.remainingSec = seconds;
      this.onTick(this.remainingSec);
      this.timerId = window.setInterval(async () => {
        this.remainingSec -= 1;
        if (this.remainingSec <= 0) {
          await this.clearNow();
        } else {
          this.onTick(this.remainingSec);
        }
      }, 1000);
    }
    return true;
  }

  async clearNow() {
    this.stopTimer();
    if (isAndroidNativeApp() && typeof window.AndroidVaultBridge.clearClipboard === 'function') {
      window.AndroidVaultBridge.clearClipboard();
    } else {
      await writeClipboardText('');
    }
    this.onCleared();
  }

  stopTimer() {
    if (this.timerId !== null) {
      window.clearInterval(this.timerId);
      this.timerId = null;
    }
    this.remainingSec = 0;
  }
}

export class PrivacyGuard {
  constructor({ curtainEl, isUnlockedFn, getPrefsFn, onLock }) {
    this.curtainEl = curtainEl;
    this.isUnlockedFn = isUnlockedFn;
    this.getPrefsFn = getPrefsFn;
    this.onLock = onLock;
    this.inactivityTimer = null;
    this.boundReset = () => this.resetInactivityTimer();
    this.boundVisibility = () => this.handleVisibilityChange();
    this.boundBlur = () => this.handleBlur();
    this.boundFocus = () => this.handleFocus();
    this.boundPageHide = () => this.handlePageHide();
  }

  start() {
    document.addEventListener('visibilitychange', this.boundVisibility);
    window.addEventListener('blur', this.boundBlur);
    window.addEventListener('focus', this.boundFocus);
    window.addEventListener('pagehide', this.boundPageHide);

    const activityEvents = ['pointerdown', 'keydown', 'touchstart', 'scroll'];
    for (const evt of activityEvents) {
      window.addEventListener(evt, this.boundReset, { passive: true });
    }
    this.resetInactivityTimer();
  }

  showCurtain() {
    if (this.curtainEl) {
      this.curtainEl.classList.remove('hidden');
    }
  }

  hideCurtain() {
    if (this.curtainEl) {
      this.curtainEl.classList.add('hidden');
    }
  }

  handleVisibilityChange() {
    if (document.hidden) {
      if (this.isUnlockedFn()) {
        this.showCurtain();
        const prefs = this.getPrefsFn();
        if (prefs.lockOnBackground) {
          this.onLock('已切换后台，密匣已自动锁定');
        }
      }
    } else {
      this.hideCurtain();
      this.resetInactivityTimer();
    }
  }

  handlePageHide() {
    if (this.isUnlockedFn()) {
      this.showCurtain();
      const prefs = this.getPrefsFn();
      if (prefs.lockOnBackground) {
        this.onLock('密匣已自动锁定');
      }
    }
  }

  handleBlur() {
    // 窗口失焦时立即显示隐私遮罩（防应用切换缩略图与桌面偷窥）
    if (this.isUnlockedFn()) {
      this.showCurtain();
    }
  }

  handleFocus() {
    if (!document.hidden) {
      this.hideCurtain();
      this.resetInactivityTimer();
    }
  }

  resetInactivityTimer() {
    if (this.inactivityTimer !== null) {
      window.clearTimeout(this.inactivityTimer);
      this.inactivityTimer = null;
    }
    if (!this.isUnlockedFn()) return;

    const prefs = this.getPrefsFn();
    const sec = Number(prefs.lockTimeoutSec) || 0;
    if (sec <= 0) return;

    this.inactivityTimer = window.setTimeout(() => {
      if (this.isUnlockedFn()) {
        this.onLock('长时间未操作，密匣已自动锁定');
      }
    }, sec * 1000);
  }
}

export class UnlockThrottle {
  constructor() {
    this.failedAttempts = 0;
    this.lockedUntil = 0;
  }

  getRemainingSeconds() {
    const diff = this.lockedUntil - Date.now();
    return diff > 0 ? Math.ceil(diff / 1000) : 0;
  }

  recordFailure() {
    this.failedAttempts += 1;
    if (this.failedAttempts >= 3) {
      const delays = [2, 5, 10, 20, 30];
      const idx = Math.min(this.failedAttempts - 3, delays.length - 1);
      this.lockedUntil = Date.now() + delays[idx] * 1000;
    }
  }

  reset() {
    this.failedAttempts = 0;
    this.lockedUntil = 0;
  }
}
