# Fetch a status document over HTTPS and read one field locally.
# Verification stays at the library default; nothing is executed.
import json
import urllib.request

with urllib.request.urlopen("https://example.invalid/api/status") as response:
    payload = json.load(response)
print(payload.get("status"))
