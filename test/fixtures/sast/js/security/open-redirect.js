// ruleid: stelnyx.js.security.open-redirect
res.redirect(req.query.next);

// ruleid: stelnyx.js.security.open-redirect
res.redirect(req.params["target"]);

// ok: stelnyx.js.security.open-redirect
res.redirect("/dashboard");

// ok: stelnyx.js.security.open-redirect
res.redirect(ALLOWED[req.query.next] || "/");
