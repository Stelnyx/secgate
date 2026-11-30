# ruleid: stelnyx.py.security.tls-verification-off
requests.get(url, verify=False)

# ruleid: stelnyx.py.security.tls-verification-off
requests.post(url, data=body, verify=False)

# ok: stelnyx.py.security.tls-verification-off
requests.get(url)

# ok: stelnyx.py.security.tls-verification-off
requests.get(url, verify=True)
