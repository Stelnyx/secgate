// ruleid: stelnyx.js.security.inner-html-dynamic
el.innerHTML = user.bio;

// ruleid: stelnyx.js.security.inner-html-dynamic
document.querySelector("#out").innerHTML = req.query.text;

// ok: stelnyx.js.security.inner-html-dynamic
el.textContent = user.bio;

// ok: stelnyx.js.security.inner-html-dynamic
el.innerHTML = "<strong>Loading</strong>";
