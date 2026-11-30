// ruleid: stelnyx.js.security.spawn-shell-option
spawn(req.body.command, {shell: true});

// ruleid: stelnyx.js.security.spawn-shell-option
execFile(userCmd, args, {shell: true});

// ok: stelnyx.js.security.spawn-shell-option
spawn("ls", [userPath]);

// ok: stelnyx.js.security.spawn-shell-option
const child = spawn("echo", [message], {shell: false});
