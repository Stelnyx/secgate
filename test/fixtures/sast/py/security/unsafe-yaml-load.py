# ruleid: stelnyx.py.security.unsafe-yaml-load
yaml.load(request.data)

# ruleid: stelnyx.py.security.unsafe-yaml-load
yaml.load(data, Loader=yaml.Loader)

# ok: stelnyx.py.security.unsafe-yaml-load
yaml.safe_load(request.data)

# ok: stelnyx.py.security.unsafe-yaml-load
yaml.load(data, Loader=yaml.SafeLoader)
