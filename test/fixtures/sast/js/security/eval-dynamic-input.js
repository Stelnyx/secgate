// ruleid: stelnyx.js.security.eval-dynamic-input
eval(req.body.code);

// ruleid: stelnyx.js.security.eval-dynamic-input
new Function(req.query.source)();

// ok: stelnyx.js.security.eval-dynamic-input
eval("1 + 1");

// ok: stelnyx.js.security.eval-dynamic-input
const answer = new Function("return 42");
answer();
