// ruleid: stelnyx.js.security.insecure-cookie-flags
res.cookie("sid", value, {httpOnly: false});

// ruleid: stelnyx.js.security.insecure-cookie-flags
res.cookie("sid", value, {secure: false});

// ok: stelnyx.js.security.insecure-cookie-flags
res.cookie("sid", value, {httpOnly: true, secure: true, sameSite: "strict"});

// ok: stelnyx.js.security.insecure-cookie-flags
res.cookie("theme", value);
