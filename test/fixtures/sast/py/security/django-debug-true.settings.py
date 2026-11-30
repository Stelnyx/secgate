# ruleid: stelnyx.py.security.django-debug-true
DEBUG = True

# ruleid: stelnyx.py.security.django-debug-true
DEBUG = True
ALLOWED_HOSTS = ["*"]

# ok: stelnyx.py.security.django-debug-true
DEBUG = False

# ok: stelnyx.py.security.django-debug-true
DEBUG = os.environ.get("DEBUG", "false") == "true"
