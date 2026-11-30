# ruleid: stelnyx.py.security.path-traversal-request
path = os.path.join(base, request.args.get("file"))

# ruleid: stelnyx.py.security.path-traversal-request
path = Path(base) / request.args["file"]

# ok: stelnyx.py.security.path-traversal-request
path = os.path.join(base, os.path.basename(request.args.get("file")))

# ok: stelnyx.py.security.path-traversal-request
path = os.path.join(base, "static.txt")
