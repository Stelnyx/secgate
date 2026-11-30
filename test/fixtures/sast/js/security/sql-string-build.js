// ruleid: stelnyx.js.security.sql-string-build
db.query("SELECT * FROM users WHERE id = " + req.params.id);

// ruleid: stelnyx.js.security.sql-string-build
pool.execute(`SELECT * FROM users WHERE name = '${name}'`);

// ok: stelnyx.js.security.sql-string-build
db.query("SELECT * FROM users WHERE id = ?", [req.params.id]);

// ok: stelnyx.js.security.sql-string-build
const sql = "SELECT * FROM users";
db.query(sql);
