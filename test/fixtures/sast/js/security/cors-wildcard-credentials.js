// ruleid: stelnyx.js.security.cors-wildcard-credentials
cors({origin: true, credentials: true});

// ruleid: stelnyx.js.security.cors-wildcard-credentials
app.use(cors({origin: "*", credentials: true}));

// ok: stelnyx.js.security.cors-wildcard-credentials
cors({origin: ["https://app.example"], credentials: true});

// ok: stelnyx.js.security.cors-wildcard-credentials
cors({origin: true});
