// Service worker mínimo: permite instalar o sistema como aplicativo.
// Não guarda nada em cache: tudo continua vindo do servidor.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', () => {});
