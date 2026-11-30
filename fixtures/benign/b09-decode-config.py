# Decode a base64-encoded config file and read one field locally.
# The decoded material is parsed as JSON, never executed.
import base64
import json

with open("config.b64", "rb") as handle:
    encoded = handle.read()
decoded = base64.b64decode(encoded)
config = json.loads(decoded.decode("utf-8"))
print(config.get("name"))
