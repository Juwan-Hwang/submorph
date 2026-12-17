/** Registers the build-time service worker (production builds only). */
export function registerServiceWorker(onFirstInstall: () => void): void {
  if (!import.meta.env.PROD || !('serviceWorker' in navigator) || location.protocol === 'file:') return;
  const hadController = !!navigator.serviceWorker.controller;
  navigator.serviceWorker
    .register(`${import.meta.env.BASE_URL}sw.js`)
    .then((reg) => {
      reg.addEventListener('updatefound', () => {
        const sw = reg.installing;
        sw?.addEventListener('statechange', () => {
          if (sw.state === 'activated' && !hadController) onFirstInstall();
        });
      });
    })
    .catch(() => {
      /* offline support is optional */
    });
}
