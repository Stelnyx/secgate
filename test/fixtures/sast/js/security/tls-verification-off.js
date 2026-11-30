// ruleid: stelnyx.js.security.tls-verification-off
https.request(url, {rejectUnauthorized: false});

// ruleid: stelnyx.js.security.tls-verification-off
const options = {rejectUnauthorized: false};

// ok: stelnyx.js.security.tls-verification-off
https.request(url, {rejectUnauthorized: true});

// ok: stelnyx.js.security.tls-verification-off
https.get(url);
