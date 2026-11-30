# ruleid: stelnyx.py.security.flask-debug-run
app.run(debug=True)

# ruleid: stelnyx.py.security.flask-debug-run
app.run(host="0.0.0.0", debug=True)

# ok: stelnyx.py.security.flask-debug-run
app.run()

# ok: stelnyx.py.security.flask-debug-run
app.run(debug=False)
