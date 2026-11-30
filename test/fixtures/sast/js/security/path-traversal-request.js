// ruleid: stelnyx.js.security.path-traversal-request
const file = path.join(UPLOAD_DIR, req.query.name);

// ruleid: stelnyx.js.security.path-traversal-request
const file = path.resolve(base, req.params["name"]);

// ok: stelnyx.js.security.path-traversal-request
const file = path.join(base, path.basename(req.query.name));

// ok: stelnyx.js.security.path-traversal-request
const allowed = {"a": "a.txt"};
const file = path.join(base, allowed[req.query.id] || "default.txt");
