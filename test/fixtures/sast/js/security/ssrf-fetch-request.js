// ruleid: stelnyx.js.security.ssrf-fetch-request
fetch(req.body.url);

// ruleid: stelnyx.js.security.ssrf-fetch-request
axios.get(req.query.endpoint);

// ok: stelnyx.js.security.ssrf-fetch-request
fetch("https://api.example.com/users");

// ok: stelnyx.js.security.ssrf-fetch-request
axios.get(BASE_URL + "/users");
