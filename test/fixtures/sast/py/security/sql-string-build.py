# ruleid: stelnyx.py.security.sql-string-build
cur.execute("SELECT * FROM users WHERE id = " + uid)

# ruleid: stelnyx.py.security.sql-string-build
db.execute(f"SELECT * FROM users WHERE name = '{name}'")

# ok: stelnyx.py.security.sql-string-build
cur.execute("SELECT * FROM users WHERE id = ?", (uid,))

# ok: stelnyx.py.security.sql-string-build
db.execute(QUERY, params)
