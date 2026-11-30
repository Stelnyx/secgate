// ruleid: stelnyx.js.security.hardcoded-client-secret
const API_KEY = "sk_live_1234567890abcdef";

// ruleid: stelnyx.js.security.hardcoded-client-secret
const clientSecret = "xoxb-1234567890abc";

// ok: stelnyx.js.security.hardcoded-client-secret
const API_KEY = process.env.API_KEY;

// ok: stelnyx.js.security.hardcoded-client-secret
const APP_NAME = "example";
