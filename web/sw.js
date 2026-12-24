/* 密码库 Service Worker：预缓存全部静态资源与本地白鹿主题图片以实现 100% 离线运行，并拒绝任何外部请求 */
const CACHE_NAME = 'password-vault-offline-v4';

const PRECACHE_URLS = [
  './',
  './index.html',
  './manifest.webmanifest',
  './css/style.css',
  './js/crypto.js',
  './js/storage.js',
  './js/security.js',
  './js/biometric.js',
  './js/app.js',
  './icons/icon.svg',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './assets/bailu/glam.jpg',
  './assets/bailu/kunning.jpg',
  './assets/bailu/rose.jpg',
  './assets/bailu/night.jpg',
  './assets/bailu/costume.jpg'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(PRECACHE_URLS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const reqUrl = new URL(event.request.url);

  if (reqUrl.origin !== self.location.origin) {
    event.respondWith(new Response('Blocked by offline policy', { status: 403 }));
    return;
  }

  if (event.request.method !== 'GET') {
    event.respondWith(new Response('Method not allowed offline', { status: 405 }));
    return;
  }

  event.respondWith(
    caches.match(event.request, { ignoreSearch: true }).then((cached) => {
      if (cached) return cached;
      return fetch(event.request).then((response) => {
        if (response && response.status === 200 && response.type === 'basic') {
          const clone = response.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone));
        }
        return response;
      }).catch(() => {
        if (event.request.mode === 'navigate') {
          return caches.match('./index.html');
        }
        return new Response('Offline', { status: 503 });
      });
    })
  );
});
