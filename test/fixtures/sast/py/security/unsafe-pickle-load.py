# ruleid: stelnyx.py.security.unsafe-pickle-load
pickle.loads(request.data)

# ruleid: stelnyx.py.security.unsafe-pickle-load
pickle.load(file_obj)

# ok: stelnyx.py.security.unsafe-pickle-load
json.loads(request.data)

# ok: stelnyx.py.security.unsafe-pickle-load
data = json.load(file_obj)
