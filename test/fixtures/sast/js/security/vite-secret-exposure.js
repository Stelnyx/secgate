// ruleid: stelnyx.js.security.vite-secret-exposure
const key = import.meta.env.VITE_STRIPE_SECRET;

// ruleid: stelnyx.js.security.vite-secret-exposure
const token = import.meta.env.VITE_API_TOKEN;

// ok: stelnyx.js.security.vite-secret-exposure
const name = import.meta.env.VITE_APP_NAME;

// ok: stelnyx.js.security.vite-secret-exposure
const key = process.env.STRIPE_SECRET;
