// ruleid: stelnyx.js.security.vm-dynamic-script
vm.runInNewContext(req.body.script);

// ruleid: stelnyx.js.security.vm-dynamic-script
vm.runInThisContext(userCode);

// ok: stelnyx.js.security.vm-dynamic-script
vm.runInNewContext("1 + 1");

// ok: stelnyx.js.security.vm-dynamic-script
const script = new vm.Script("return 42");
script.runInNewContext();
