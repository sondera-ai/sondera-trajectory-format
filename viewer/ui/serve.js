// Serves the built app on loopback unless HOST names another address.
if (!process.env.HOST) process.env.HOST = '127.0.0.1';
await import('./build/index.js');
