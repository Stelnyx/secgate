// ruleid: stelnyx.js.security.math-random-token
const token = Math.random().toString(36);

// ruleid: stelnyx.js.security.math-random-token
let sessionId = Math.random();

// ok: stelnyx.js.security.math-random-token
const id = randomBytes(32).toString("hex");

// ok: stelnyx.js.security.math-random-token
const token = crypto.randomUUID();
