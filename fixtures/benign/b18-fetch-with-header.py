"""Fetch a status document with an Authorization header from the environment.

The header rules (G23/G27) match curl/wget invocations only; a library
fetch with a variable-derived header must scan clean.
"""
import json
import os
import urllib.request

API_URL = "https://api.example.invalid/v1/status"
request = urllib.request.Request(
    API_URL,
    headers={"Authorization": "Bearer " + os.environ.get("API_TOKEN", "")},
)
with urllib.request.urlopen(request, timeout=10) as response:
    payload = json.loads(response.read().decode("utf-8"))
print(payload.get("status", "unknown"))
