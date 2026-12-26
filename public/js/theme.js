// Loaded before the page paints, so the chosen theme never flashes. Dark is the default.
document.documentElement.dataset.theme = (() => { try { return localStorage.getItem('bw-theme') === 'light' ? 'light' : 'dark'; } catch { return 'dark'; } })();
