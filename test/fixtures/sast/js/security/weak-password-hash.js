// ruleid: stelnyx.js.security.weak-password-hash
createHash("md5").update(password);

// ruleid: stelnyx.js.security.weak-password-hash
createHash("sha1").update(req.body.password);

// ok: stelnyx.js.security.weak-password-hash
createHash("sha256").update(password);

// ok: stelnyx.js.security.weak-password-hash
createHash("md5").update(fileBytes);
