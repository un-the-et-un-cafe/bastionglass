# Synthetic fixture: a benign resource id with same-line flags, including a variable-reference Authorization header (G52 section 2, dimension E).
curl -H "Authorization: Bearer $TOKEN" -o out.json "https://api.example.com/v1/sk-abcdefghij1234567890abcdef12"
