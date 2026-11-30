# ruleid: stelnyx.py.security.os-system-dynamic
os.system("ping " + host)

# ruleid: stelnyx.py.security.os-system-dynamic
os.popen(f"cat {user_file}")

# ok: stelnyx.py.security.os-system-dynamic
os.system("ls -la")

# ok: stelnyx.py.security.os-system-dynamic
subprocess.run(["ping", host], check=True)
