package com.vaultbox.offline;

import android.annotation.SuppressLint;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.webkit.WebViewAssetLoader;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * 密码库离线原生容器：
 * 1. FLAG_SECURE：禁止其他软件截屏、录屏，并在多任务切换界面隐藏预览画面。
 * 2. 零联网权限 + WebViewAssetLoader：通过 https://appassets.androidplatform.net/ 加载本地 APK 资产，
 *    满足 Web Crypto API 安全上下文要求，同时在内核层与 WebView 层双重阻断一切网络通信。
 * 3. AndroidKeyStore + BiometricPrompt 硬件级指纹/面容解锁：主密码仅以硬件绑定密文保存，
 *    每次解锁必须通过实时生物识别验证才可解封；手机新增指纹时旧密钥自动失效。
 * 4. 原生安全剪贴板与 SAF 加密备份导入/导出。
 */
public class MainActivity extends AppCompatActivity {

    private static final String ASSET_HOST = "appassets.androidplatform.net";
    private static final String START_URL = "https://" + ASSET_HOST + "/assets/www/index.html";

    private static final String KEYSTORE_PROVIDER = "AndroidKeyStore";
    private static final String BIO_KEY_ALIAS = "password_vault_bio_aes_key_v1";
    private static final String BIO_PREFS_NAME = "password_vault_bio_prefs";
    private static final String KEY_BIO_CT = "wrapped_master_ct";
    private static final String KEY_BIO_IV = "wrapped_master_iv";

    private WebView webView;
    private WebViewAssetLoader assetLoader;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private Runnable pendingClipboardClear;

    private ValueCallback<Uri[]> filePathCallback;
    private String pendingExportContent;

    private final ActivityResultLauncher<Intent> fileChooserLauncher =
            registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
                if (filePathCallback == null) return;
                Uri[] results = null;
                if (result.getResultCode() == RESULT_OK && result.getData() != null) {
                    Uri dataUri = result.getData().getData();
                    if (dataUri != null) {
                        results = new Uri[]{dataUri};
                    }
                }
                filePathCallback.onReceiveValue(results);
                filePathCallback = null;
            });

    private final ActivityResultLauncher<Intent> exportBackupLauncher =
            registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
                String content = pendingExportContent;
                pendingExportContent = null;

                if (result.getResultCode() != RESULT_OK || result.getData() == null || result.getData().getData() == null || content == null) {
                    notifyBackupResult(false, "已取消导出备份");
                    return;
                }

                Uri targetUri = result.getData().getData();
                try (OutputStream out = getContentResolver().openOutputStream(targetUri)) {
                    if (out == null) {
                        notifyBackupResult(false, "无法写入目标文件");
                        return;
                    }
                    out.write(content.getBytes(StandardCharsets.UTF_8));
                    out.flush();
                    notifyBackupResult(true, "加密备份已成功保存");
                } catch (Exception e) {
                    notifyBackupResult(false, "保存备份失败");
                }
            });

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // 核心防护：阻止截屏、录屏及最近任务列表缩略图泄露密码
        getWindow().setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
        );

        assetLoader = new WebViewAssetLoader.Builder()
                .setDomain(ASSET_HOST)
                .addPathHandler("/assets/", new WebViewAssetLoader.AssetsPathHandler(this))
                .build();

        webView = new WebView(this);
        setContentView(webView);

        WebView.setWebContentsDebuggingEnabled(false);

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setDatabaseEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setGeolocationEnabled(false);
        settings.setSaveFormData(false);
        settings.setSupportMultipleWindows(false);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);

        webView.addJavascriptInterface(new AndroidVaultBridge(), "AndroidVaultBridge");

        webView.setWebViewClient(new WebViewClient() {
            @Nullable
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                if (uri != null
                        && "https".equalsIgnoreCase(uri.getScheme())
                        && ASSET_HOST.equalsIgnoreCase(uri.getHost())) {
                    WebResourceResponse resp = assetLoader.shouldInterceptRequest(uri);
                    if (resp != null) {
                        return resp;
                    }
                }
                return new WebResourceResponse(
                        "text/plain",
                        "UTF-8",
                        403,
                        "Blocked by Offline Policy",
                        null,
                        new ByteArrayInputStream(new byte[0])
                );
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                boolean isLocal = uri != null
                        && "https".equalsIgnoreCase(uri.getScheme())
                        && ASSET_HOST.equalsIgnoreCase(uri.getHost());
                return !isLocal;
            }
        });

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback, FileChooserParams params) {
                if (filePathCallback != null) {
                    filePathCallback.onReceiveValue(null);
                }
                filePathCallback = callback;

                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("*/*");
                fileChooserLauncher.launch(intent);
                return true;
            }
        });

        webView.loadUrl(START_URL);
    }

    private void evalJs(String js) {
        if (webView == null) return;
        mainHandler.post(() -> {
            if (webView != null) {
                webView.evaluateJavascript(js, null);
            }
        });
    }

    private void notifyBackupResult(boolean success, String message) {
        evalJs("window.__onNativeBackupResult && window.__onNativeBackupResult("
                + success + "," + JSONObject.quote(message) + ");");
    }

    private void notifyBioEnroll(boolean success, String message) {
        evalJs("window.__onBiometricEnrollResult && window.__onBiometricEnrollResult("
                + success + "," + JSONObject.quote(message) + ");");
    }

    private void notifyBioUnlock(boolean success, String payloadOrErr) {
        evalJs("window.__onBiometricUnlockResult && window.__onBiometricUnlockResult("
                + success + "," + JSONObject.quote(payloadOrErr) + ");");
    }

    private SharedPreferences getBioPrefs() {
        return getSharedPreferences(BIO_PREFS_NAME, Context.MODE_PRIVATE);
    }

    private boolean canUseStrongBiometric() {
        BiometricManager bm = BiometricManager.from(this);
        return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                == BiometricManager.BIOMETRIC_SUCCESS;
    }

    private void deleteBiometricKeyAndData() {
        try {
            KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
            ks.load(null);
            if (ks.containsAlias(BIO_KEY_ALIAS)) {
                ks.deleteEntry(BIO_KEY_ALIAS);
            }
        } catch (Exception ignored) {
        }
        getBioPrefs().edit().clear().apply();
    }

    private SecretKey createBiometricKey() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER);
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                BIO_KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
        } else {
            builder.setUserAuthenticationValidityDurationSeconds(-1);
        }

        kg.init(builder.build());
        return kg.generateKey();
    }

    private SecretKey loadBiometricKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
        ks.load(null);
        return (SecretKey) ks.getKey(BIO_KEY_ALIAS, null);
    }

    private void startBiometricEnroll(String masterPassword) {
        if (!canUseStrongBiometric()) {
            notifyBioEnroll(false, "当前手机未录入可用的指纹或面容");
            return;
        }
        try {
            deleteBiometricKeyAndData();
            SecretKey key = createBiometricKey();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key);

            BiometricPrompt prompt = new BiometricPrompt(
                    this,
                    ContextCompat.getMainExecutor(this),
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationSucceeded(@NonNull BiometricPrompt.AuthenticationResult result) {
                            try {
                                BiometricPrompt.CryptoObject co = result.getCryptoObject();
                                if (co == null || co.getCipher() == null) {
                                    notifyBioEnroll(false, "硬件加密对象异常");
                                    return;
                                }
                                Cipher authedCipher = co.getCipher();
                                byte[] ct = authedCipher.doFinal(masterPassword.getBytes(StandardCharsets.UTF_8));
                                byte[] iv = authedCipher.getIV();
                                getBioPrefs().edit()
                                        .putString(KEY_BIO_CT, Base64.encodeToString(ct, Base64.NO_WRAP))
                                        .putString(KEY_BIO_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                                        .apply();
                                notifyBioEnroll(true, "已开启指纹 / 面容快捷解锁");
                            } catch (Exception e) {
                                deleteBiometricKeyAndData();
                                notifyBioEnroll(false, "保存生物识别密钥失败");
                            }
                        }

                        @Override
                        public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
                            deleteBiometricKeyAndData();
                            notifyBioEnroll(false, errString.toString());
                        }
                    }
            );

            BiometricPrompt.PromptInfo info = new BiometricPrompt.PromptInfo.Builder()
                    .setTitle("开启指纹 / 面容解锁")
                    .setSubtitle("验证通过后，下次进入密码库无需手动输入主密码")
                    .setNegativeButtonText("取消")
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .build();

            prompt.authenticate(info, new BiometricPrompt.CryptoObject(cipher));
        } catch (Exception e) {
            deleteBiometricKeyAndData();
            notifyBioEnroll(false, "初始化系统生物识别失败");
        }
    }

    private void startBiometricUnlock() {
        SharedPreferences prefs = getBioPrefs();
        String ctB64 = prefs.getString(KEY_BIO_CT, null);
        String ivB64 = prefs.getString(KEY_BIO_IV, null);
        if (ctB64 == null || ivB64 == null) {
            notifyBioUnlock(false, "尚未开启指纹或面容解锁");
            return;
        }
        try {
            SecretKey key = loadBiometricKey();
            if (key == null) {
                deleteBiometricKeyAndData();
                notifyBioUnlock(false, "生物识别密钥已失效，请用主密码解锁后重新开启");
                return;
            }
            byte[] iv = Base64.decode(ivB64, Base64.NO_WRAP);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));

            BiometricPrompt prompt = new BiometricPrompt(
                    this,
                    ContextCompat.getMainExecutor(this),
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationSucceeded(@NonNull BiometricPrompt.AuthenticationResult result) {
                            try {
                                BiometricPrompt.CryptoObject co = result.getCryptoObject();
                                if (co == null || co.getCipher() == null) {
                                    notifyBioUnlock(false, "硬件解密失败");
                                    return;
                                }
                                byte[] ct = Base64.decode(ctB64, Base64.NO_WRAP);
                                byte[] plain = co.getCipher().doFinal(ct);
                                notifyBioUnlock(true, new String(plain, StandardCharsets.UTF_8));
                            } catch (Exception e) {
                                notifyBioUnlock(false, "解码失败，请改用主密码解锁");
                            }
                        }

                        @Override
                        public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
                            notifyBioUnlock(false, errString.toString());
                        }
                    }
            );

            BiometricPrompt.PromptInfo info = new BiometricPrompt.PromptInfo.Builder()
                    .setTitle("解锁密码库")
                    .setSubtitle("请验证指纹或面容")
                    .setNegativeButtonText("改用主密码")
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .build();

            prompt.authenticate(info, new BiometricPrompt.CryptoObject(cipher));
        } catch (KeyPermanentlyInvalidatedException e) {
            deleteBiometricKeyAndData();
            notifyBioUnlock(false, "检测到系统指纹/面容变更，出于安全请先用主密码解锁并重新开启");
        } catch (Exception e) {
            notifyBioUnlock(false, "请改用主密码解锁");
        }
    }

    private void clearSystemClipboard() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null) return;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            cm.clearPrimaryClip();
        } else {
            cm.setPrimaryClip(ClipData.newPlainText("", ""));
        }
    }

    @Override
    protected void onDestroy() {
        if (pendingClipboardClear != null) {
            mainHandler.removeCallbacks(pendingClipboardClear);
            pendingClipboardClear = null;
        }
        if (webView != null) {
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }

    public class AndroidVaultBridge {

        @JavascriptInterface
        public String getSecurityInfo() {
            try {
                JSONObject info = new JSONObject();
                info.put("flagSecure", true);
                info.put("noInternetPermission", true);
                info.put("sensitiveClipboard", Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU);
                info.put("allowBackupDisabled", true);
                info.put("biometricHardware", canUseStrongBiometric());
                return info.toString();
            } catch (Exception e) {
                return "{}";
            }
        }

        @JavascriptInterface
        public boolean isBiometricAvailable() {
            return canUseStrongBiometric();
        }

        @JavascriptInterface
        public boolean isBiometricEnrolled() {
            SharedPreferences prefs = getBioPrefs();
            return prefs.contains(KEY_BIO_CT) && prefs.contains(KEY_BIO_IV);
        }

        @JavascriptInterface
        public void enableBiometric(@NonNull String masterPassword) {
            mainHandler.post(() -> startBiometricEnroll(masterPassword));
        }

        @JavascriptInterface
        public void authenticateBiometric() {
            mainHandler.post(() -> startBiometricUnlock());
        }

        @JavascriptInterface
        public void disableBiometric() {
            mainHandler.post(() -> deleteBiometricKeyAndData());
        }

        @JavascriptInterface
        public void copyPlain(@NonNull String text) {
            mainHandler.post(() -> {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("PasswordVault", text));
                }
            });
        }

        @JavascriptInterface
        public void copySensitive(@NonNull String secret, int clearAfterSec) {
            mainHandler.post(() -> {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm == null) return;

                ClipData clip = ClipData.newPlainText("PasswordVaultSecret", secret);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    PersistableBundle extras = new PersistableBundle();
                    extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
                    clip.getDescription().setExtras(extras);
                }
                cm.setPrimaryClip(clip);

                if (pendingClipboardClear != null) {
                    mainHandler.removeCallbacks(pendingClipboardClear);
                    pendingClipboardClear = null;
                }
                if (clearAfterSec > 0) {
                    pendingClipboardClear = () -> {
                        clearSystemClipboard();
                        pendingClipboardClear = null;
                    };
                    mainHandler.postDelayed(pendingClipboardClear, clearAfterSec * 1000L);
                }
            });
        }

        @JavascriptInterface
        public void clearClipboard() {
            mainHandler.post(() -> {
                if (pendingClipboardClear != null) {
                    mainHandler.removeCallbacks(pendingClipboardClear);
                    pendingClipboardClear = null;
                }
                clearSystemClipboard();
            });
        }

        @JavascriptInterface
        public void exportBackup(@NonNull String filename, @NonNull String content) {
            mainHandler.post(() -> {
                pendingExportContent = content;
                Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("application/octet-stream");
                intent.putExtra(Intent.EXTRA_TITLE, filename);
                exportBackupLauncher.launch(intent);
            });
        }
    }
}
