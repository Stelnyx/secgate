// ruleid: stelnyx.js.security.jwt-decode-as-auth
const user = jwt.decode(token);

// ruleid: stelnyx.js.security.jwt-decode-as-auth
jwt.decode(req.headers.authorization);

// ok: stelnyx.js.security.jwt-decode-as-auth
const user = jwt.verify(token, key);

// ok: stelnyx.js.security.jwt-decode-as-auth
const payload = JSON.parse(token);
