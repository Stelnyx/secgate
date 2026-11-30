# ruleid: stelnyx.py.security.eval-dynamic-input
eval(request.args["expr"])

# ruleid: stelnyx.py.security.eval-dynamic-input
eval(user_input)

# ok: stelnyx.py.security.eval-dynamic-input
ast.literal_eval(value)

# ok: stelnyx.py.security.eval-dynamic-input
eval("1 + 1")
