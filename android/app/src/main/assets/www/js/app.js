import {
  isWebCryptoAvailable,
  createEncryptedEnvelope,
  encryptVaultWithKey,
  decryptEnvelope,
  validateEnvelopeStructure,
  generateStrongPassword,
  evaluatePasswordStrength,
  generateEntryId,
  DEFAULT_ITERATIONS
} from './crypto.js';

import {
  loadEncryptedEnvelope,
  saveEncryptedEnvelope,
  wipeEncryptedEnvelope,
  loadPrefs,
  savePrefs,
  clearPrefs,
  exportEnvelopeFile,
  requestPersistentStorage
} from './storage.js';

import {
  ClipboardGuard,
  PrivacyGuard,
  UnlockThrottle,
  getNativeSecurityCapabilities,
  isAndroidNativeApp
} from './security.js';

import {
  getBiometricSupport,
  isBiometricEnabled,
  enrollBiometric,
  authenticateWithBiometric,
  disableBiometric
} from './biometric.js';

const DEFAULT_CATEGORIES = [
  { id: 'social', label: '社交' },
  { id: 'shopping', label: '购物' },
  { id: 'finance', label: '金融' },
  { id: 'work', label: '工作' },
  { id: 'entertainment', label: '娱乐' },
  { id: 'other', label: '其他' }
];

const WALLPAPERS = [
  { id: 'glam', label: '金色霓虹', src: './assets/bailu/glam.jpg' },
  { id: 'kunning', label: '宁安如梦', src: './assets/bailu/kunning.jpg' },
  { id: 'night', label: '夜色回眸', src: './assets/bailu/night.jpg' },
  { id: 'rose', label: '玫瑰柔光', src: './assets/bailu/rose.jpg' },
  { id: 'costume', label: '青衣笑颜', src: './assets/bailu/costume.jpg' },
  { id: 'minimal', label: '极简纯色', src: '' }
];

const WALLPAPER_MAP = Object.fromEntries(WALLPAPERS.map((w) => [w.id, w]));

// 宝石鎏金玫瑰色系头像背景
const AVATAR_COLORS = [
  'linear-gradient(135deg, #d87a96, #9d4565)',
  'linear-gradient(135deg, #b87c6c, #8c4d4d)',
  'linear-gradient(135deg, #9a74a8, #634678)',
  'linear-gradient(135deg, #c98f63, #965d3b)',
  'linear-gradient(135deg, #6b8fa3, #426378)',
  'linear-gradient(135deg, #c76b88, #8a3a58)'
];

const state = {
  unlocked: false,
  cryptoKey: null,
  sessionMasterPassword: '', // 仅在解锁态暂存内存用于开启生物识别，锁定时立即清空
  saltB64: null,
  iterations: DEFAULT_ITERATIONS,
  envelope: null,
  vault: null, // { version: 2, categories: [...], entries: [...] }
  prefs: loadPrefs(),
  activeCategory: 'all',
  searchQuery: '',
  currentDetailId: null,
  detailPasswordVisible: false,
  pendingImportEnvelope: null,
  pendingImportFilename: '',
  importFromLockedScreen: false,
  reminderDismissedThisSession: false,
  persistentStorageGranted: false,
  bioSupport: { available: false, mode: 'none', label: '' },
  bioEnabled: false,
  autoBioAttempted: false
};

const throttle = new UnlockThrottle();
let clipboardGuard = null;
let privacyGuard = null;

const $ = (id) => document.getElementById(id);

function showToast(message, duration = 2400) {
  const container = $('toast-container');
  const el = document.createElement('div');
  el.className = 'toast';
  el.textContent = message;
  container.appendChild(el);
  requestAnimationFrame(() => el.classList.add('show'));
  window.setTimeout(() => {
    el.classList.remove('show');
    window.setTimeout(() => el.remove(), 220);
  }, duration);
}

function applyTheme(theme) {
  const root = document.documentElement;
  if (theme === 'light' || theme === 'dark') {
    root.setAttribute('data-theme', theme);
  } else {
    root.removeAttribute('data-theme');
  }
}

function applyWallpaper(wpId) {
  const validId = Object.prototype.hasOwnProperty.call(WALLPAPER_MAP, wpId) ? wpId : 'glam';
  document.body.setAttribute('data-wallpaper', validId);
  const src = WALLPAPER_MAP[validId].src || WALLPAPER_MAP.glam.src;
  const setupImg = $('setup-portrait-img');
  const unlockImg = $('unlock-portrait-img');
  if (setupImg) setupImg.src = src;
  if (unlockImg) unlockImg.src = src;

  document.querySelectorAll('#wallpaper-picker .wp-card').forEach((card) => {
    card.classList.toggle('active', card.dataset.wallpaper === validId);
  });
}

function applyClarity(clarity) {
  const valid = ['clear', 'soft', 'deep'].includes(clarity) ? clarity : 'clear';
  document.body.setAttribute('data-clarity', valid);
}

function cycleNextPhotoWallpaper() {
  const photoIds = WALLPAPERS.filter((w) => w.id !== 'minimal').map((w) => w.id);
  const curIdx = photoIds.indexOf(state.prefs.wallpaper);
  const nextId = photoIds[(curIdx + 1) % photoIds.length];
  state.prefs.wallpaper = nextId;
  savePrefs(state.prefs);
  applyWallpaper(nextId);
  showToast(`已切换：白鹿 · ${WALLPAPER_MAP[nextId].label}`);
}

function ensureVaultCategories(vault) {
  if (!vault) return [];
  if (!Array.isArray(vault.categories) || vault.categories.length === 0) {
    vault.categories = DEFAULT_CATEGORIES.map((c) => ({ ...c }));
  }
  // 确保始终保留兜底分类 "other"
  if (!vault.categories.some((c) => c.id === 'other')) {
    vault.categories.push({ id: 'other', label: '其他' });
  }
  return vault.categories;
}

function getCategoryLabel(catId) {
  const cats = ensureVaultCategories(state.vault);
  const found = cats.find((c) => c.id === catId);
  return found ? found.label : '其他';
}

function showView(viewId) {
  for (const id of ['insecure-view', 'setup-view', 'unlock-view', 'app-view']) {
    $(id).classList.toggle('hidden', id !== viewId);
  }
}

function openModal(modalId) {
  $(modalId).classList.remove('hidden');
}

function closeModal(modalId) {
  $(modalId).classList.add('hidden');
  if (modalId === 'detail-modal') {
    state.currentDetailId = null;
    state.detailPasswordVisible = false;
    $('detail-password').textContent = '';
  }
  if (modalId === 'editor-modal') {
    $('editor-form').reset();
    $('edit-id').value = '';
    $('edit-password').type = 'password';
    $('generator-panel').classList.add('hidden');
    $('editor-error').classList.add('hidden');
  }
  if (modalId === 'categories-modal') {
    $('new-category-input').value = '';
    clearError('category-error');
  }
  if (modalId === 'import-modal') {
    $('import-form').reset();
    $('import-error').classList.add('hidden');
    state.pendingImportEnvelope = null;
  }
}

function closeAllModals() {
  for (const id of ['detail-modal', 'editor-modal', 'categories-modal', 'transfer-modal', 'settings-modal', 'import-modal']) {
    closeModal(id);
  }
}

function showError(elId, msg) {
  const el = $(elId);
  el.textContent = msg;
  el.classList.remove('hidden');
}

function clearError(elId) {
  const el = $(elId);
  el.textContent = '';
  el.classList.add('hidden');
}

function setStrengthUI(barEl, textEl, password) {
  const info = evaluatePasswordStrength(password);
  const widths = ['0%', '25%', '50%', '78%', '100%'];
  barEl.style.width = widths[info.score];
  barEl.className = `strength-bar strength-${info.color}`;
  if (textEl) textEl.textContent = info.label;
}

function hashColor(text) {
  let h = 0;
  for (let i = 0; i < text.length; i++) {
    h = ((h << 5) - h + text.charCodeAt(i)) | 0;
  }
  return AVATAR_COLORS[Math.abs(h) % AVATAR_COLORS.length];
}

function getInitialChar(title) {
  const trimmed = (title || '?').trim();
  return Array.from(trimmed)[0]?.toUpperCase() || '?';
}

function formatDateTime(ts) {
  if (!ts) return '未知';
  const d = new Date(ts);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

async function persistVault(markDirty = true) {
  if (!state.unlocked || !state.cryptoKey || !state.vault) {
    throw new Error('密码库未解锁');
  }
  const envelope = await encryptVaultWithKey(
    state.vault,
    state.cryptoKey,
    state.saltB64,
    state.iterations
  );
  await saveEncryptedEnvelope(envelope);
  state.envelope = envelope;
  if (markDirty) {
    state.prefs.dirtySinceBackup = true;
    savePrefs(state.prefs);
    updateBackupReminder();
  }
}

function refreshUnlockBioUI() {
  const showBio = Boolean(state.bioSupport.available && state.bioEnabled);
  $('unlock-bio-box').classList.toggle('hidden', !showBio);
  $('unlock-submit-btn').classList.toggle('btn-outline', showBio);
  $('unlock-submit-btn').classList.toggle('btn-primary', !showBio);
}

function lockVault(reason = '') {
  closeAllModals();

  if (state.vault && Array.isArray(state.vault.entries)) {
    for (const item of state.vault.entries) {
      item.password = '';
      item.username = '';
      item.notes = '';
    }
    state.vault.entries.length = 0;
  }

  state.unlocked = false;
  state.cryptoKey = null;
  state.sessionMasterPassword = '';
  state.saltB64 = null;
  state.vault = null;
  state.searchQuery = '';
  state.activeCategory = 'all';

  $('search-input').value = '';
  $('search-clear-btn').classList.add('hidden');
  $('unlock-password').value = '';
  $('unlock-password').type = 'password';
  clearError('unlock-error');
  $('entry-list').textContent = '';

  if (privacyGuard) privacyGuard.hideCurtain();

  refreshUnlockBioUI();
  showView(state.envelope ? 'unlock-view' : 'setup-view');
  if (reason) showToast(reason);
}

function updateBackupReminder() {
  const shouldShow =
    state.unlocked &&
    state.prefs.dirtySinceBackup &&
    !state.reminderDismissedThisSession &&
    state.vault &&
    state.vault.entries.length > 0;
  $('backup-reminder').classList.toggle('hidden', !shouldShow);
}

function populateEditorCategorySelect(selectedId = 'other') {
  const sel = $('edit-category');
  sel.textContent = '';
  const cats = ensureVaultCategories(state.vault);
  let hasMatch = false;
  for (const cat of cats) {
    const opt = document.createElement('option');
    opt.value = cat.id;
    opt.textContent = cat.label;
    if (cat.id === selectedId) {
      opt.selected = true;
      hasMatch = true;
    }
    sel.appendChild(opt);
  }
  if (!hasMatch && sel.options.length > 0) {
    sel.value = cats.some((c) => c.id === 'other') ? 'other' : cats[0].id;
  }
}

function renderCategoryTabs() {
  const wrap = $('category-tabs');
  wrap.textContent = '';

  const userCats = ensureVaultCategories(state.vault);
  const allTabs = [
    { id: 'all', label: '全部' },
    { id: 'fav', label: '★ 常用' },
    ...userCats
  ];

  // 如果当前选中分类被删了，自动切回全部
  if (!allTabs.some((t) => t.id === state.activeCategory)) {
    state.activeCategory = 'all';
  }

  for (const cat of allTabs) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `cat-tab${state.activeCategory === cat.id ? ' active' : ''}`;
    btn.setAttribute('role', 'tab');
    btn.setAttribute('aria-selected', String(state.activeCategory === cat.id));
    btn.textContent = cat.label;
    btn.addEventListener('click', () => {
      state.activeCategory = cat.id;
      renderCategoryTabs();
      renderEntryList();
    });
    wrap.appendChild(btn);
  }
}

function renderCategoryManageList() {
  const listEl = $('category-manage-list');
  listEl.textContent = '';
  const cats = ensureVaultCategories(state.vault);
  const entries = state.vault?.entries || [];

  for (const cat of cats) {
    const count = entries.filter((e) => (e.category || 'other') === cat.id).length;
    const isProtected = cat.id === 'other';

    const row = document.createElement('div');
    row.className = 'cat-manage-row';

    const left = document.createElement('div');
    left.className = 'cat-manage-left';

    const nameEl = document.createElement('span');
    nameEl.className = 'cat-manage-name';
    nameEl.textContent = cat.label;

    const countEl = document.createElement('span');
    countEl.className = 'cat-manage-count';
    countEl.textContent = `${count} 条`;

    left.appendChild(nameEl);
    left.appendChild(countEl);

    const actions = document.createElement('div');
    actions.className = 'cat-manage-actions';

    if (isProtected) {
      const tag = document.createElement('span');
      tag.className = 'cat-default-tag';
      tag.textContent = '默认兜底';
      actions.appendChild(tag);
    } else {
      const renameBtn = document.createElement('button');
      renameBtn.type = 'button';
      renameBtn.className = 'btn btn-xs btn-outline';
      renameBtn.textContent = '重命名';
      renameBtn.addEventListener('click', async () => {
        const nextName = window.prompt('请输入新的分类名称（最多 12 字）：', cat.label);
        if (nextName === null) return;
        const trimmed = nextName.trim();
        if (!trimmed) {
          showToast('分类名称不能为空');
          return;
        }
        if (trimmed.length > 12) {
          showToast('分类名称请控制在 12 个字以内');
          return;
        }
        if (cats.some((c) => c.id !== cat.id && c.label === trimmed)) {
          showToast('已存在同名分类');
          return;
        }
        cat.label = trimmed;
        await persistVault(true);
        renderCategoryTabs();
        renderCategoryManageList();
        renderEntryList();
        showToast(`分类已重命名为“${trimmed}”`);
      });

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn btn-xs btn-danger-outline';
      delBtn.textContent = '删除';
      delBtn.addEventListener('click', async () => {
        const msg = count > 0
          ? `确定删除分类“${cat.label}”吗？该分类下的 ${count} 条账号记录会自动移至“其他”，不会丢失。`
          : `确定删除分类“${cat.label}”吗？`;
        if (!window.confirm(msg)) return;

        for (const item of entries) {
          if (item.category === cat.id) {
            item.category = 'other';
          }
        }
        state.vault.categories = cats.filter((c) => c.id !== cat.id);
        if (state.activeCategory === cat.id) {
          state.activeCategory = 'all';
        }
        await persistVault(true);
        renderCategoryTabs();
        renderCategoryManageList();
        renderEntryList();
        showToast(`已删除分类“${cat.label}”`);
      });

      actions.appendChild(renameBtn);
      actions.appendChild(delBtn);
    }

    row.appendChild(left);
    row.appendChild(actions);
    listEl.appendChild(row);
  }
}

function openCategoriesModal() {
  clearError('category-error');
  $('new-category-input').value = '';
  renderCategoryManageList();
  openModal('categories-modal');
}

function getFilteredEntries() {
  const entries = state.vault?.entries || [];
  const q = state.searchQuery.trim().toLowerCase();

  return entries
    .filter((entry) => {
      if (state.activeCategory === 'fav' && !entry.favorite) return false;
      if (state.activeCategory !== 'all' && state.activeCategory !== 'fav') {
        if ((entry.category || 'other') !== state.activeCategory) return false;
      }
      if (!q) return true;
      const hay = [
        entry.title || '',
        entry.username || '',
        entry.url || '',
        entry.notes || '',
        getCategoryLabel(entry.category)
      ].join('\n').toLowerCase();
      return hay.includes(q);
    })
    .sort((a, b) => {
      if (Boolean(a.favorite) !== Boolean(b.favorite)) {
        return a.favorite ? -1 : 1;
      }
      return (b.updatedAt || 0) - (a.updatedAt || 0);
    });
}

function renderEntryList() {
  const listEl = $('entry-list');
  const emptyEl = $('empty-state');
  listEl.textContent = '';

  const total = state.vault?.entries?.length || 0;
  $('vault-count-sub').textContent = `共 ${total} 条记录`;

  const filtered = getFilteredEntries();
  if (filtered.length === 0) {
    emptyEl.classList.remove('hidden');
    if (total === 0) {
      $('empty-title').textContent = '还没有保存任何账号密码';
      $('empty-desc').textContent = '点击右下角“+”添加你的第一条软件账号记录';
    } else {
      $('empty-title').textContent = '没有找到匹配的记录';
      $('empty-desc').textContent = '换个关键词或切换分类试试';
    }
    return;
  }

  emptyEl.classList.add('hidden');
  const frag = document.createDocumentFragment();

  for (const entry of filtered) {
    const card = document.createElement('div');
    card.className = 'entry-card';
    card.tabIndex = 0;
    card.setAttribute('role', 'button');

    const avatar = document.createElement('div');
    avatar.className = 'entry-avatar';
    avatar.style.background = hashColor(entry.title || '?');
    avatar.textContent = getInitialChar(entry.title);

    const info = document.createElement('div');
    info.className = 'entry-info';

    const titleRow = document.createElement('div');
    titleRow.className = 'entry-title-row';

    const titleSpan = document.createElement('span');
    titleSpan.className = 'entry-title';
    titleSpan.textContent = entry.title;
    titleRow.appendChild(titleSpan);

    if (entry.favorite) {
      const star = document.createElement('span');
      star.className = 'entry-star';
      star.textContent = '★';
      star.setAttribute('aria-label', '常用');
      titleRow.appendChild(star);
    }

    const subRow = document.createElement('div');
    subRow.className = 'entry-sub-row';

    const sub = document.createElement('span');
    sub.className = 'entry-sub';
    sub.textContent = entry.username || '（未填账号）';

    const tag = document.createElement('span');
    tag.className = 'entry-mini-tag';
    tag.textContent = getCategoryLabel(entry.category);

    subRow.appendChild(sub);
    subRow.appendChild(tag);

    info.appendChild(titleRow);
    info.appendChild(subRow);

    const actions = document.createElement('div');
    actions.className = 'entry-quick-actions';

    const copyPwdBtn = document.createElement('button');
    copyPwdBtn.type = 'button';
    copyPwdBtn.className = 'btn btn-xs btn-soft';
    copyPwdBtn.textContent = '复制密码';
    copyPwdBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      handleCopySecret(entry.password);
    });

    actions.appendChild(copyPwdBtn);

    card.appendChild(avatar);
    card.appendChild(info);
    card.appendChild(actions);

    card.addEventListener('click', () => openDetailModal(entry.id));
    card.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openDetailModal(entry.id);
      }
    });

    frag.appendChild(card);
  }

  listEl.appendChild(frag);
}

function openDetailModal(entryId) {
  const entry = state.vault?.entries.find((e) => e.id === entryId);
  if (!entry) return;

  state.currentDetailId = entryId;
  state.detailPasswordVisible = false;

  const avatar = $('detail-avatar');
  avatar.textContent = getInitialChar(entry.title);
  avatar.style.background = hashColor(entry.title);

  $('detail-title').textContent = entry.title;
  $('detail-category-badge').textContent = getCategoryLabel(entry.category);
  $('detail-username').textContent = entry.username || '（未填写）';
  $('detail-copy-user-btn').disabled = !entry.username;

  updateDetailPasswordDisplay(entry.password);

  if (entry.url) {
    $('detail-url-row').classList.remove('hidden');
    $('detail-url').textContent = entry.url;
  } else {
    $('detail-url-row').classList.add('hidden');
  }

  if (entry.notes) {
    $('detail-notes-row').classList.remove('hidden');
    $('detail-notes').textContent = entry.notes;
  } else {
    $('detail-notes-row').classList.add('hidden');
  }

  $('detail-updated-at').textContent = `最后更新：${formatDateTime(entry.updatedAt)}`;
  $('detail-fav-btn').textContent = entry.favorite ? '★ 已收藏' : '☆ 收藏';

  openModal('detail-modal');
}

function updateDetailPasswordDisplay(password) {
  const el = $('detail-password');
  const btn = $('detail-toggle-pass-btn');
  if (state.detailPasswordVisible) {
    el.textContent = password;
    el.classList.remove('password-masked');
    btn.textContent = '隐藏';
  } else {
    el.textContent = '•'.repeat(Math.min(Math.max(password.length, 8), 16));
    el.classList.add('password-masked');
    btn.textContent = '显示';
  }
}

function openEditorModal(entry = null) {
  clearError('editor-error');
  $('generator-panel').classList.add('hidden');

  if (entry) {
    $('editor-title').textContent = '编辑账号密码';
    $('edit-id').value = entry.id;
    $('edit-title').value = entry.title || '';
    populateEditorCategorySelect(entry.category || 'other');
    $('edit-favorite').checked = Boolean(entry.favorite);
    $('edit-username').value = entry.username || '';
    $('edit-password').value = entry.password || '';
    $('edit-url').value = entry.url || '';
    $('edit-notes').value = entry.notes || '';
  } else {
    $('editor-title').textContent = '新增账号密码';
    $('editor-form').reset();
    $('edit-id').value = '';
    const defaultCat =
      state.activeCategory !== 'all' && state.activeCategory !== 'fav'
        ? state.activeCategory
        : 'other';
    populateEditorCategorySelect(defaultCat);
  }

  $('edit-password').type = 'password';
  setStrengthUI($('edit-strength-bar'), null, $('edit-password').value);
  openModal('editor-modal');
  window.setTimeout(() => $('edit-title').focus(), 60);
}

async function handleCopySecret(secret) {
  if (!secret) {
    showToast('密码为空');
    return;
  }
  const timeoutSec = Number(state.prefs.clipTimeoutSec) || 0;
  const ok = await clipboardGuard.copySecret(secret, timeoutSec);
  if (ok) {
    if (timeoutSec > 0) {
      showToast(`已复制密码，${timeoutSec} 秒后自动清空剪贴板`);
    } else {
      showToast('已复制密码');
    }
  } else {
    showToast('复制失败，请点击“显示”后直接查看');
  }
}

function renderSecurityStatus() {
  const list = $('security-status-list');
  list.textContent = '';

  const native = getNativeSecurityCapabilities();
  const isStandalonePWA =
    window.matchMedia('(display-mode: standalone)').matches ||
    Boolean(window.navigator.standalone);

  const items = [
    {
      ok: true,
      label: '加密算法',
      value: `AES-256-GCM + PBKDF2 (${(state.iterations / 1000).toFixed(0)}k 次)`
    },
    {
      ok: true,
      label: '联网隔离',
      value: native.isAndroidNative
        ? '已彻底断网（无 Android 联网权限 + WebView 拦截）'
        : '严格断网（CSP connect-src none + 本地离线缓存）'
    },
    {
      ok: state.bioEnabled,
      label: '指纹 / 面容解锁',
      value: state.bioEnabled
        ? `已开启（${state.bioSupport.label}）`
        : state.bioSupport.available
          ? '设备支持，可在上方开关一键启用'
          : '当前设备未检测到生物识别硬件（装到手机后可开启）'
    },
    {
      ok: true,
      label: '防截屏与窥屏',
      value: native.isAndroidNative
        ? '系统级 FLAG_SECURE 防截屏/录屏 + 切后台锁定'
        : '切后台隐私遮罩 + 自动锁定'
    },
    {
      ok: native.isAndroidNative || isStandalonePWA || state.persistentStorageGranted,
      label: '运行模式',
      value: native.isAndroidNative
        ? '安卓离线原生版（禁止云备份与 ADB 导出）'
        : isStandalonePWA
          ? '独立离线应用模式 (PWA)'
          : '浏览器离线模式（建议添加到主屏幕并定期备份）'
    }
  ];

  for (const item of items) {
    const row = document.createElement('div');
    row.className = 'status-item';

    const dot = document.createElement('span');
    dot.className = `dot ${item.ok ? 'dot-green' : 'dot-amber'}`;

    const textWrap = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'status-label';
    title.textContent = item.label;

    const val = document.createElement('div');
    val.className = 'status-val';
    val.textContent = item.value;

    textWrap.appendChild(title);
    textWrap.appendChild(val);
    row.appendChild(dot);
    row.appendChild(textWrap);
    list.appendChild(row);
  }
}

async function openSettingsModal() {
  state.bioEnabled = await isBiometricEnabled();
  applyWallpaper(state.prefs.wallpaper);

  $('setting-lock-bg').checked = Boolean(state.prefs.lockOnBackground);
  $('setting-lock-timeout').value = String(state.prefs.lockTimeoutSec);
  $('setting-clip-timeout').value = String(state.prefs.clipTimeoutSec);
  $('setting-theme').value = state.prefs.theme || 'system';
  $('setting-clarity').value = state.prefs.bgClarity || 'clear';

  const bioToggle = $('setting-bio-toggle');
  const bioDesc = $('setting-bio-desc');
  const autoBioRow = $('setting-auto-bio-row');

  if (state.bioSupport.available) {
    bioToggle.disabled = false;
    bioToggle.checked = state.bioEnabled;
    bioDesc.textContent = state.bioEnabled
      ? `已开启（${state.bioSupport.label}），下次进入直接刷指纹或面容`
      : '开启后进入软件直接验证指纹或面容，省去每次输密码';
    autoBioRow.classList.toggle('hidden', !state.bioEnabled);
    $('setting-auto-bio').checked = Boolean(state.prefs.autoBiometric);
  } else {
    bioToggle.disabled = true;
    bioToggle.checked = false;
    bioDesc.textContent = '当前电脑/浏览器未检测到指纹或面容硬件；安装到安卓或 iPhone 后即可在此一键开启';
    autoBioRow.classList.add('hidden');
  }

  $('last-backup-info').textContent = state.prefs.lastBackupAt
    ? `上次导出备份：${formatDateTime(state.prefs.lastBackupAt)}`
    : '上次导出备份：尚未备份（建议录入常用账号后导出一次）';

  $('change-master-form').reset();
  clearError('change-master-msg');
  renderSecurityStatus();
  openModal('settings-modal');
}

function openTransferModal() {
  const count = state.vault?.entries?.length || 0;
  $('transfer-count-info').textContent = `当前密码库共 ${count} 条加密记录`;
  $('transfer-backup-info').textContent = state.prefs.lastBackupAt
    ? `上次导出：${formatDateTime(state.prefs.lastBackupAt)}`
    : '上次导出：尚未导出备份（建议随时导出一份防丢）';
  openModal('transfer-modal');
}

async function handleExportBackup() {
  if (!state.envelope) {
    showToast('当前没有可导出的数据');
    return;
  }
  try {
    const { filename, mode, cancelled } = await exportEnvelopeFile(state.envelope);
    if (cancelled) {
      showToast('已取消导出');
      return;
    }

    state.prefs.lastBackupAt = Date.now();
    state.prefs.dirtySinceBackup = false;
    savePrefs(state.prefs);
    updateBackupReminder();

    const backupText = `上次导出备份：${formatDateTime(state.prefs.lastBackupAt)}`;
    if ($('last-backup-info')) {
      $('last-backup-info').textContent = backupText;
    }
    if ($('transfer-backup-info')) {
      $('transfer-backup-info').textContent = `上次导出：${formatDateTime(state.prefs.lastBackupAt)}`;
    }

    if (mode === 'android-native') {
      showToast('请在弹出的系统界面选择保存位置');
    } else if (mode === 'web-share') {
      showToast('加密备份文件已导出');
    } else {
      showToast(`已导出加密备份：${filename}`);
    }
  } catch (err) {
    showToast(err?.message || '导出备份失败，请重试');
  }
}

function triggerImportFilePicker(fromLockedScreen) {
  state.importFromLockedScreen = fromLockedScreen;
  const input = $('hidden-file-input');
  input.value = '';
  input.click();
}

function enterUnlockedApp() {
  state.unlocked = true;
  state.reminderDismissedThisSession = false;
  ensureVaultCategories(state.vault);
  showView('app-view');
  renderCategoryTabs();
  renderEntryList();
  updateBackupReminder();
  privacyGuard.resetInactivityTimer();
}

async function unlockWithPassword(password) {
  const latestEnvelope = await loadEncryptedEnvelope();
  if (!latestEnvelope) {
    showView('setup-view');
    return false;
  }
  const { vaultData, key, saltB64, iterations } = await decryptEnvelope(latestEnvelope, password);
  throttle.reset();

  state.envelope = latestEnvelope;
  state.vault = vaultData;
  state.cryptoKey = key;
  state.sessionMasterPassword = password;
  state.saltB64 = saltB64;
  state.iterations = iterations;

  $('unlock-password').value = '';
  enterUnlockedApp();
  return true;
}

async function handleBiometricUnlockClick() {
  clearError('unlock-error');
  const btn = $('unlock-bio-btn');
  btn.disabled = true;
  try {
    const masterPwd = await authenticateWithBiometric();
    await unlockWithPassword(masterPwd);
  } catch (err) {
    showError('unlock-error', err.message || '指纹或面容验证未通过，可输入主密码解锁');
  } finally {
    btn.disabled = false;
  }
}

function bindEvents() {
  document.querySelectorAll('.toggle-vis-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = $(btn.dataset.target);
      if (!target) return;
      target.type = target.type === 'password' ? 'text' : 'password';
    });
  });

  document.querySelectorAll('[data-close]').forEach((btn) => {
    btn.addEventListener('click', () => closeModal(btn.dataset.close));
  });
  document.querySelectorAll('.modal-backdrop').forEach((backdrop) => {
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) closeModal(backdrop.id);
    });
  });

  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeAllModals();
  });

  // --- 首次创建主密码 ---
  $('setup-password').addEventListener('input', (e) => {
    setStrengthUI($('setup-strength-bar'), $('setup-strength-text'), e.target.value);
  });

  $('setup-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearError('setup-error');

    const pwd = $('setup-password').value;
    const confirm = $('setup-confirm').value;

    if (pwd.length < 6) {
      showError('setup-error', '主密码长度至少需要 6 位');
      return;
    }
    if (pwd !== confirm) {
      showError('setup-error', '两次输入的主密码不一致');
      return;
    }

    const submitBtn = $('setup-submit-btn');
    submitBtn.disabled = true;
    submitBtn.textContent = '正在创建加密密码库…';

    try {
      const initialVault = {
        version: 2,
        createdAt: Date.now(),
        categories: DEFAULT_CATEGORIES.map((c) => ({ ...c })),
        entries: []
      };
      const { envelope, key, saltB64, iterations } = await createEncryptedEnvelope(
        initialVault,
        pwd,
        DEFAULT_ITERATIONS
      );
      await saveEncryptedEnvelope(envelope);

      state.envelope = envelope;
      state.cryptoKey = key;
      state.sessionMasterPassword = pwd;
      state.saltB64 = saltB64;
      state.iterations = iterations;
      state.vault = initialVault;

      // 如果设备支持且勾选了开启生物识别，立即引导指纹/面容验证绑定
      let bioToast = '密码库已创建，所有数据仅加密保存在本机';
      if (state.bioSupport.available && $('setup-enable-bio').checked) {
        try {
          await enrollBiometric(pwd);
          state.bioEnabled = true;
          bioToast = '密码库已创建，并成功开启指纹 / 面容快捷解锁';
        } catch {
          state.bioEnabled = false;
          bioToast = '密码库已创建（生物识别未完成，可稍后在设置中开启）';
        }
      }

      $('setup-password').value = '';
      $('setup-confirm').value = '';
      enterUnlockedApp();
      showToast(bioToast, 3000);
    } catch (err) {
      showError('setup-error', err.message || '创建失败，请重试');
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = '创建并进入密码库';
    }
  });

  $('setup-restore-btn').addEventListener('click', () => triggerImportFilePicker(true));
  $('unlock-restore-btn').addEventListener('click', () => triggerImportFilePicker(true));

  // --- 解锁页面 ---
  $('unlock-bio-btn').addEventListener('click', handleBiometricUnlockClick);

  $('unlock-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearError('unlock-error');

    const remain = throttle.getRemainingSeconds();
    if (remain > 0) {
      showError('unlock-error', `密码连续输错，请 ${remain} 秒后再试`);
      return;
    }

    const pwd = $('unlock-password').value;
    if (!pwd) {
      showError('unlock-error', '请输入主密码');
      return;
    }

    const btn = $('unlock-submit-btn');
    btn.disabled = true;
    btn.textContent = '正在校验解密…';

    try {
      await unlockWithPassword(pwd);
    } catch (err) {
      throttle.recordFailure();
      const cooldown = throttle.getRemainingSeconds();
      const suffix = cooldown > 0 ? `（请 ${cooldown} 秒后再试）` : '';
      showError('unlock-error', (err.message || '主密码错误') + suffix);
    } finally {
      btn.disabled = false;
      btn.textContent = '主密码解锁';
    }
  });

  // --- 主界面操作 ---
  $('cycle-wallpaper-btn').addEventListener('click', cycleNextPhotoWallpaper);
  $('lock-now-btn').addEventListener('click', () => lockVault('密码库已手动锁定'));
  $('open-transfer-btn').addEventListener('click', openTransferModal);
  $('open-settings-btn').addEventListener('click', openSettingsModal);
  $('add-entry-fab').addEventListener('click', () => openEditorModal(null));
  $('manage-cats-btn').addEventListener('click', openCategoriesModal);
  $('transfer-export-btn').addEventListener('click', () => handleExportBackup());
  $('transfer-import-btn').addEventListener('click', () => {
    closeModal('transfer-modal');
    triggerImportFilePicker(false);
  });
  $('settings-open-cats-btn').addEventListener('click', () => {
    closeModal('settings-modal');
    openCategoriesModal();
  });

  $('search-input').addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    $('search-clear-btn').classList.toggle('hidden', !state.searchQuery);
    renderEntryList();
  });

  $('search-clear-btn').addEventListener('click', () => {
    state.searchQuery = '';
    $('search-input').value = '';
    $('search-clear-btn').classList.add('hidden');
    renderEntryList();
    $('search-input').focus();
  });

  $('clipboard-clear-now-btn').addEventListener('click', async () => {
    await clipboardGuard.clearNow();
    showToast('剪贴板已清空');
  });

  $('reminder-export-btn').addEventListener('click', handleExportBackup);
  $('reminder-dismiss-btn').addEventListener('click', () => {
    state.reminderDismissedThisSession = true;
    updateBackupReminder();
  });

  // --- 自定义分类新增表单 ---
  $('add-category-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearError('category-error');

    const raw = $('new-category-input').value.trim();
    if (!raw) {
      showError('category-error', '请输入分类名称');
      return;
    }
    if (raw.length > 12) {
      showError('category-error', '分类名称最多 12 个字');
      return;
    }

    const cats = ensureVaultCategories(state.vault);
    if (cats.some((c) => c.label === raw)) {
      showError('category-error', '该分类名称已存在');
      return;
    }

    const newCat = { id: `cat_${generateEntryId().slice(0, 8)}`, label: raw };
    // 插到“其他”之前，保持“其他”在最后
    const otherIdx = cats.findIndex((c) => c.id === 'other');
    if (otherIdx >= 0) {
      cats.splice(otherIdx, 0, newCat);
    } else {
      cats.push(newCat);
    }

    await persistVault(true);
    $('new-category-input').value = '';
    renderCategoryTabs();
    renderCategoryManageList();
    showToast(`已添加分类“${raw}”`);
  });

  // --- 详情弹窗 ---
  $('detail-copy-user-btn').addEventListener('click', async () => {
    const entry = state.vault?.entries.find((x) => x.id === state.currentDetailId);
    if (!entry || !entry.username) return;
    const ok = await clipboardGuard.copyPlain(entry.username);
    showToast(ok ? '已复制账号' : '复制失败');
  });

  $('detail-toggle-pass-btn').addEventListener('click', () => {
    const entry = state.vault?.entries.find((x) => x.id === state.currentDetailId);
    if (!entry) return;
    state.detailPasswordVisible = !state.detailPasswordVisible;
    updateDetailPasswordDisplay(entry.password);
  });

  $('detail-copy-pass-btn').addEventListener('click', () => {
    const entry = state.vault?.entries.find((x) => x.id === state.currentDetailId);
    if (!entry) return;
    handleCopySecret(entry.password);
  });

  $('detail-copy-url-btn').addEventListener('click', async () => {
    const entry = state.vault?.entries.find((x) => x.id === state.currentDetailId);
    if (!entry || !entry.url) return;
    const ok = await clipboardGuard.copyPlain(entry.url);
    showToast(ok ? '已复制网址' : '复制失败');
  });

  $('detail-fav-btn').addEventListener('click', async () => {
    const entry = state.vault?.entries.find((x) => x.id === state.currentDetailId);
    if (!entry) return;
    entry.favorite = !entry.favorite;
    entry.updatedAt = Date.now();
    await persistVault(true);
    $('detail-fav-btn').textContent = entry.favorite ? '★ 已收藏' : '☆ 收藏';
    renderEntryList();
    showToast(entry.favorite ? '已加入常用置顶' : '已取消常用置顶');
  });

  $('detail-edit-btn').addEventListener('click', () => {
    const entry = state.vault?.entries.find((x) => x.id === state.currentDetailId);
    if (!entry) return;
    closeModal('detail-modal');
    openEditorModal(entry);
  });

  $('detail-delete-btn').addEventListener('click', async () => {
    const entry = state.vault?.entries.find((x) => x.id === state.currentDetailId);
    if (!entry) return;
    if (!window.confirm(`确定要删除“${entry.title}”的账号记录吗？删除后不可撤销。`)) return;

    state.vault.entries = state.vault.entries.filter((x) => x.id !== entry.id);
    await persistVault(true);
    closeModal('detail-modal');
    renderEntryList();
    showToast('已删除并重新加密保存');
  });

  // --- 新增/编辑与随机密码生成器 ---
  $('edit-password').addEventListener('input', (e) => {
    setStrengthUI($('edit-strength-bar'), null, e.target.value);
  });

  $('toggle-gen-btn').addEventListener('click', () => {
    $('generator-panel').classList.toggle('hidden');
  });

  $('gen-length').addEventListener('input', (e) => {
    $('gen-length-val').textContent = e.target.value;
  });

  $('gen-apply-btn').addEventListener('click', () => {
    const pwd = generateStrongPassword({
      length: Number($('gen-length').value),
      upper: $('gen-upper').checked,
      lower: $('gen-lower').checked,
      digits: $('gen-digits').checked,
      symbols: $('gen-symbols').checked,
      excludeAmbiguous: $('gen-no-ambiguous').checked
    });
    const input = $('edit-password');
    input.value = pwd;
    input.type = 'text';
    setStrengthUI($('edit-strength-bar'), null, pwd);
    showToast('已生成随机强密码');
  });

  $('editor-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearError('editor-error');

    const id = $('edit-id').value;
    const title = $('edit-title').value.trim();
    const category = $('edit-category').value || 'other';
    const favorite = $('edit-favorite').checked;
    const username = $('edit-username').value.trim();
    const password = $('edit-password').value;
    const url = $('edit-url').value.trim();
    const notes = $('edit-notes').value.trim();

    if (!title) {
      showError('editor-error', '请填写软件或网站名称');
      return;
    }
    if (!password) {
      showError('editor-error', '请填写密码');
      return;
    }

    const saveBtn = $('editor-save-btn');
    saveBtn.disabled = true;
    saveBtn.textContent = '加密保存中…';

    try {
      const now = Date.now();
      if (id) {
        const idx = state.vault.entries.findIndex((x) => x.id === id);
        if (idx >= 0) {
          state.vault.entries[idx] = {
            ...state.vault.entries[idx],
            title,
            category,
            favorite,
            username,
            password,
            url,
            notes,
            updatedAt: now
          };
        }
      } else {
        state.vault.entries.push({
          id: generateEntryId(),
          title,
          category,
          favorite,
          username,
          password,
          url,
          notes,
          createdAt: now,
          updatedAt: now
        });
      }

      await persistVault(true);
      closeModal('editor-modal');
      renderEntryList();
      showToast(id ? '修改已加密保存' : '新账号已加密保存');
    } catch (err) {
      showError('editor-error', err.message || '保存失败');
    } finally {
      saveBtn.disabled = false;
      saveBtn.textContent = '加密保存';
    }
  });

  // --- 白鹿主题壁纸切换 ---
  document.querySelectorAll('#wallpaper-picker .wp-card').forEach((card) => {
    card.addEventListener('click', () => {
      const wp = card.dataset.wallpaper;
      state.prefs.wallpaper = wp;
      savePrefs(state.prefs);
      applyWallpaper(wp);
      showToast(`已切换：${WALLPAPER_MAP[wp]?.label || '新封面'}`);
    });
  });

  $('setting-clarity').addEventListener('change', (e) => {
    state.prefs.bgClarity = e.target.value;
    savePrefs(state.prefs);
    applyClarity(state.prefs.bgClarity);
  });

  // --- 生物识别开关 ---
  $('setting-bio-toggle').addEventListener('change', async (e) => {
    const wantEnable = e.target.checked;
    if (wantEnable) {
      try {
        await enrollBiometric(state.sessionMasterPassword);
        state.bioEnabled = true;
        $('setting-auto-bio-row').classList.remove('hidden');
        $('setting-bio-desc').textContent = `已开启（${state.bioSupport.label}），下次进入直接刷指纹或面容`;
        renderSecurityStatus();
        showToast('已开启指纹 / 面容快捷解锁');
      } catch (err) {
        e.target.checked = false;
        state.bioEnabled = false;
        showToast(err.message || '开启指纹/面容解锁失败');
      }
    } else {
      await disableBiometric();
      state.bioEnabled = false;
      $('setting-auto-bio-row').classList.add('hidden');
      $('setting-bio-desc').textContent = '开启后进入软件直接验证指纹或面容，省去每次输密码';
      renderSecurityStatus();
      showToast('已关闭指纹 / 面容快捷解锁');
    }
  });

  $('setting-auto-bio').addEventListener('change', (e) => {
    state.prefs.autoBiometric = e.target.checked;
    savePrefs(state.prefs);
  });

  // --- 其他设置 ---
  $('setting-lock-bg').addEventListener('change', (e) => {
    state.prefs.lockOnBackground = e.target.checked;
    savePrefs(state.prefs);
  });

  $('setting-lock-timeout').addEventListener('change', (e) => {
    state.prefs.lockTimeoutSec = Number(e.target.value);
    savePrefs(state.prefs);
    privacyGuard.resetInactivityTimer();
  });

  $('setting-clip-timeout').addEventListener('change', (e) => {
    state.prefs.clipTimeoutSec = Number(e.target.value);
    savePrefs(state.prefs);
  });

  $('setting-theme').addEventListener('change', (e) => {
    state.prefs.theme = e.target.value;
    savePrefs(state.prefs);
    applyTheme(state.prefs.theme);
  });

  $('export-backup-btn').addEventListener('click', handleExportBackup);
  $('import-backup-btn').addEventListener('click', () => triggerImportFilePicker(false));

  $('hidden-file-input').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      validateEnvelopeStructure(parsed);

      state.pendingImportEnvelope = parsed;
      state.pendingImportFilename = file.name;

      $('import-file-info').textContent = `已选择备份文件：${file.name}（${formatDateTime(parsed.savedAt)}）`;
      $('import-mode-wrap').classList.toggle('hidden', state.importFromLockedScreen);
      $('import-password').value = '';
      clearError('import-error');
      openModal('import-modal');
      window.setTimeout(() => $('import-password').focus(), 60);
    } catch (err) {
      showToast(err.message || '不是有效的密码库加密备份文件');
    }
  });

  $('import-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearError('import-error');

    const pwd = $('import-password').value;
    if (!pwd) {
      showError('import-error', '请输入该备份对应的主密码');
      return;
    }
    if (!state.pendingImportEnvelope) {
      showError('import-error', '备份文件状态已失效，请重新选择');
      return;
    }

    const btn = $('import-submit-btn');
    btn.disabled = true;
    btn.textContent = '正在校验解密…';

    try {
      const decrypted = await decryptEnvelope(state.pendingImportEnvelope, pwd);
      const importedEntries = decrypted.vaultData.entries;
      const importedCats = Array.isArray(decrypted.vaultData.categories)
        ? decrypted.vaultData.categories
        : [];

      if (state.importFromLockedScreen || !state.unlocked) {
        await saveEncryptedEnvelope(state.pendingImportEnvelope);
        state.envelope = state.pendingImportEnvelope;
        state.vault = decrypted.vaultData;
        state.cryptoKey = decrypted.key;
        state.sessionMasterPassword = pwd;
        state.saltB64 = decrypted.saltB64;
        state.iterations = decrypted.iterations;
        state.prefs.dirtySinceBackup = false;
        state.prefs.lastBackupAt = state.pendingImportEnvelope.savedAt || Date.now();
        savePrefs(state.prefs);

        closeModal('import-modal');
        enterUnlockedApp();
        showToast(`已成功恢复 ${importedEntries.length} 条加密记录`);
      } else {
        const mode = $('import-mode').value;
        if (mode === 'replace') {
          state.vault.entries = importedEntries;
          if (importedCats.length > 0) {
            state.vault.categories = importedCats;
          }
        } else {
          // 合并自定义分类
          const existingCats = ensureVaultCategories(state.vault);
          for (const ic of importedCats) {
            if (ic && ic.id && ic.label && !existingCats.some((c) => c.id === ic.id)) {
              const otherIdx = existingCats.findIndex((c) => c.id === 'other');
              if (otherIdx >= 0) existingCats.splice(otherIdx, 0, ic);
              else existingCats.push(ic);
            }
          }
          // 合并账号记录
          const existingMap = new Map(state.vault.entries.map((item) => [item.id, item]));
          for (const item of importedEntries) {
            const prev = existingMap.get(item.id);
            if (!prev || (item.updatedAt || 0) >= (prev.updatedAt || 0)) {
              existingMap.set(item.id, item);
            }
          }
          state.vault.entries = Array.from(existingMap.values());
        }
        await persistVault(false);
        closeModal('import-modal');
        closeModal('settings-modal');
        renderCategoryTabs();
        renderEntryList();
        showToast(`导入成功，当前共 ${state.vault.entries.length} 条记录`);
      }
    } catch (err) {
      showError('import-error', err.message || '备份密码错误或文件已损坏');
    } finally {
      btn.disabled = false;
      btn.textContent = '解密并导入';
    }
  });

  // --- 修改主密码 ---
  $('change-master-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearError('change-master-msg');

    const oldPwd = $('old-master-input').value;
    const newPwd = $('new-master-input').value;
    const confirmPwd = $('new-master-confirm').value;

    if (!oldPwd || !newPwd) {
      showError('change-master-msg', '请填写完整当前主密码与新主密码');
      return;
    }
    if (newPwd.length < 6) {
      showError('change-master-msg', '新主密码长度至少需要 6 位');
      return;
    }
    if (newPwd !== confirmPwd) {
      showError('change-master-msg', '两次输入的新主密码不一致');
      return;
    }

    const btn = $('change-master-btn');
    btn.disabled = true;
    btn.textContent = '正在重新加密全库…';

    try {
      await decryptEnvelope(state.envelope, oldPwd);

      const { envelope, key, saltB64, iterations } = await createEncryptedEnvelope(
        state.vault,
        newPwd,
        DEFAULT_ITERATIONS
      );
      await saveEncryptedEnvelope(envelope);

      state.envelope = envelope;
      state.cryptoKey = key;
      state.sessionMasterPassword = newPwd;
      state.saltB64 = saltB64;
      state.iterations = iterations;
      state.prefs.dirtySinceBackup = true;
      savePrefs(state.prefs);
      updateBackupReminder();

      // 主密码已变更：如之前开启过生物识别，清除旧绑定并提示重新验证开启
      if (state.bioEnabled) {
        await disableBiometric();
        state.bioEnabled = false;
        $('setting-bio-toggle').checked = false;
        $('setting-auto-bio-row').classList.add('hidden');
        showToast('主密码已更新，请重新开启一次指纹/面容解锁', 3200);
      } else {
        showToast('主密码已更新，全库已使用新密钥重新加密');
      }

      $('change-master-form').reset();
    } catch (err) {
      showError('change-master-msg', err.message || '当前主密码不正确');
    } finally {
      btn.disabled = false;
      btn.textContent = '更新主密码并重新加密';
    }
  });

  // --- 清空此软件全部数据 ---
  $('wipe-vault-btn').addEventListener('click', async () => {
    const ok1 = window.confirm('确定要清空“密码库”软件内的全部账号记录与设置吗？\n（仅清除本软件数据，不会影响手机里的其他软件或照片文件）');
    if (!ok1) return;
    const ok2 = window.confirm('再次确认：清除后软件内的密码将无法找回，确定继续清空吗？');
    if (!ok2) return;

    await wipeEncryptedEnvelope();
    await disableBiometric();
    clearPrefs();
    state.envelope = null;
    state.bioEnabled = false;
    state.prefs = loadPrefs();
    applyTheme(state.prefs.theme);
    applyWallpaper(state.prefs.wallpaper);
    lockVault('已清空此软件全部数据');
  });

  window.__onNativeBackupResult = (success, message) => {
    showToast(message || (success ? '加密备份已保存' : '已取消备份'));
  };
}

async function registerOfflineServiceWorker() {
  if (!('serviceWorker' in navigator)) return;
  if (getNativeSecurityCapabilities().isAndroidNative) return;
  try {
    await navigator.serviceWorker.register('./sw.js', { scope: './' });
  } catch {
    // ignore
  }
}

async function init() {
  applyTheme(state.prefs.theme);
  applyWallpaper(state.prefs.wallpaper);
  applyClarity(state.prefs.bgClarity);

  if (!isWebCryptoAvailable()) {
    showView('insecure-view');
    return;
  }

  clipboardGuard = new ClipboardGuard(
    (remainSec) => {
      $('clipboard-banner-text').textContent = `密码已复制，${remainSec} 秒后自动清空剪贴板`;
      $('clipboard-banner').classList.remove('hidden');
    },
    () => {
      $('clipboard-banner').classList.add('hidden');
    }
  );

  privacyGuard = new PrivacyGuard({
    curtainEl: $('privacy-curtain'),
    isUnlockedFn: () => state.unlocked,
    getPrefsFn: () => state.prefs,
    onLock: (msg) => lockVault(msg)
  });
  privacyGuard.start();

  bindEvents();
  state.persistentStorageGranted = await requestPersistentStorage();
  state.bioSupport = await getBiometricSupport();
  state.bioEnabled = await isBiometricEnabled();

  if (state.bioSupport.available) {
    $('setup-bio-option').classList.remove('hidden');
    $('setup-bio-sub').textContent = `支持 ${state.bioSupport.label}，下次直接刷一下就能进`;
  }

  registerOfflineServiceWorker();

  try {
    state.envelope = await loadEncryptedEnvelope();
  } catch {
    state.envelope = null;
  }

  if (state.envelope) {
    refreshUnlockBioUI();
    showView('unlock-view');
    // Android 原生壳可直接自动弹出指纹/面容；iOS Safari 要求由点击按钮直接触发，避免页面加载时被拦截报错
    if (
      isAndroidNativeApp() &&
      state.bioSupport.available &&
      state.bioEnabled &&
      state.prefs.autoBiometric &&
      !state.autoBioAttempted
    ) {
      state.autoBioAttempted = true;
      window.setTimeout(() => handleBiometricUnlockClick(), 180);
    } else {
      window.setTimeout(() => $('unlock-password').focus(), 80);
    }
  } else {
    showView('setup-view');
    window.setTimeout(() => $('setup-password').focus(), 80);
  }
}

init();
