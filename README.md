# 密码库 · 纯离线个人密码管理工具（白鹿主题版）

一个专为个人日常查密码打造的**纯本地、零联网、零第三方依赖**轻量级密码管理工具。
支持 **指纹 / 面容快捷解锁**、**自定义分类增删改**、**优雅克制的白鹿主题（3 套离线精选封面 + 极简纯色模式）**，以及 **Android 离线原生 APK** 与 **iOS 免费离线应用（PWA）**。

---

## 一、核心功能与安全防护

1. **指纹 / 面容快捷解锁**
   - **Android 离线 APK**：采用 Jetpack `BiometricPrompt` + `AndroidKeyStore` 硬件级 AES-256-GCM 密钥封装主密码，验证指纹/面容通过后即时解锁；手机新增指纹时旧密钥自动失效。
   - **iOS Safari PWA**：调用系统原生 WebAuthn 平台认证器（Face ID / Touch ID），支持首次创建时直接开启，或后续在设置里开关。
2. **自定义分类（增加 / 重命名 / 删除）**
   - 点击主界面分类栏右侧 **「✎ 分类」** 或在设置中即可随时新增、重命名、删除分类。
   - 分类数据同样加密存储在密码库内并随 `.vault` 备份同步；删除分类时，其下账号会自动归入“其他”，绝不丢失。
3. **优雅克制的白鹿主题（100% 本地离线图片）**
   - 内置 3 张本地压缩精选白鹿高清写真（玫瑰柔光 / 夜色氛围 / 青衣笑颜）+ 极简纯色模式，可在设置中一键切换，**零网络加载**。
4. **防其他软件窃取的 6 重防护**
   - **彻底断网隔离**：Android 移除 `INTERNET` 权限 + WebView 拦截外部请求；Web/PWA 严格 CSP `connect-src 'none'`。
   - **全库强加密落盘**：PBKDF2-HMAC-SHA256（600,000 次迭代）+ AES-256-GCM 认证加密 + 每次保存全新随机 IV + 4KB 块填充隐藏条目规模。
   - **防截屏/录屏/后台窥屏**：Android 系统级 `FLAG_SECURE`，Web/iOS 切后台瞬间虚化遮罩并自动锁定。
   - **防剪贴板窃取与输入法学习**：支持直接点“显示”查看密码；复制后 20 秒自动清空剪贴板（Android 13+ 标记 `EXTRA_IS_SENSITIVE` 隐藏系统预览）。
   - **禁止系统备份导出**：`allowBackup="false"` 与 `data_extraction_rules.xml` 阻断云备份与 `adb backup`。
   - **清晰防误操作**：清空数据明确标注为「清空此软件全部数据」，仅清理本密码库内记录，不影响手机其他软件与文件。

---

## 二、Ubuntu 电脑上立即试用

```bash
python3 scripts/serve.py 8765
```

浏览器访问：
- 主应用：`http://localhost:8765/web/`
- 加密自检：`http://localhost:8765/tests/test_crypto.html`

---

## 三、Android 离线 APK 与 iOS 离线使用

- **Android APK（零本机配置推荐）**：推送到 GitHub 私有仓库，运行 Actions 中的 `Build Offline Android APK`，自动编译并校验无联网权限后下载 `app-debug.apk` 直接安装。
- **Android APK（Ubuntu 本机）**：安装 JDK 17、Gradle 与 Android SDK 后执行 `bash scripts/build-apk.sh debug`。
- **iPhone (iOS) 永久免费离线使用**：将 `web/` 静态目录部署到免费 HTTPS 托管（如 GitHub Pages / Cloudflare Pages，不含任何密码），用 iPhone Safari 打开一次 → 分享 → **「添加到主屏幕」**，即可断网永久离线使用（无需 \$99 开发者账号、无 7 天过期）。
