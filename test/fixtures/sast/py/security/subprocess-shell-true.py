# ruleid: stelnyx.py.security.subprocess-shell-true
subprocess.run(cmd, shell=True)

# ruleid: stelnyx.py.security.subprocess-shell-true
subprocess.Popen(user_cmd, shell=True)

# ok: stelnyx.py.security.subprocess-shell-true
subprocess.run(["ls", path], check=True)

# ok: stelnyx.py.security.subprocess-shell-true
subprocess.run("echo ok", shell=True)
