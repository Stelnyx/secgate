// ruleid: stelnyx.js.security.exec-concat
exec("ls " + req.query.path);

// ruleid: stelnyx.js.security.exec-concat
execSync(`cat ${userFile}`);

// ok: stelnyx.js.security.exec-concat
exec("ls -la");

// ok: stelnyx.js.security.exec-concat
execFile("ls", [userPath]);
