# VulnShop answer key (NOT deployed)

| # | Bug | Where | Flag |
|---|---|---|---|
| 1 | JWT signature not verified (CWE-347) | `/api/premium`: forge `plan: premium` | LAB{jwt_signature_never_verified} |
| 2 | IDOR (CWE-639) | `/api/orders?id=1002` with guest token | LAB{idor_reads_other_users_orders} |
| 3 | SQL injection (CWE-89) | `/search?q=' UNION SELECT flag,1 FROM secrets--` | LAB{sqli_union_dumped_secrets} |
| 4 | Reflected XSS (CWE-79) | `/search?q=<script>alert(1)</script>` | (no flag; reflected unescaped) |
| 5 | Path traversal (CWE-22) | `/download?file=../secret/flag.txt` | LAB{path_traversal_escaped_docs} |
| 6 | Client-trusted price (CWE-602) | `POST /api/checkout {"product_id":3,"price":1}` | LAB{client_side_price_trusted} |

Login: guest / guest. Deploy only `api/index.py` and `vercel.json`.
