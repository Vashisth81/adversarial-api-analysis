# Adversarial Security Analysis — Web Application & API

Manual and automated tooling for adversarial API security testing. Covers Broken Object Level Authorization (BOLA/IDOR), mass assignment, excessive data exposure, rate-limit bypass, and JWT attack chains including algorithm confusion and weak-secret brute-force.

## Tools

| File | Purpose |
|---|---|
| `fuzzer.py` | REST API fuzzer — BOLA, mass assignment, data exposure, rate limiting |
| `jwt_analyzer.py` | JWT attack suite — alg:none, weak secrets, algorithm confusion, claim analysis |

## Vulnerabilities covered

### API Fuzzer
- **BOLA / IDOR** — Access objects belonging to other users by iterating IDs
- **Mass Assignment** — Send privileged fields (`role`, `is_admin`, `balance`) and check if accepted
- **Excessive Data Exposure** — Flag sensitive fields (`password`, `token`, `ssn`, etc.) in responses
- **Missing Rate Limiting** — Detect absence of 429 responses on auth/sensitive endpoints

### JWT Analyzer
- **alg:none bypass** — Forge unsigned tokens with multiple `none` variants
- **Weak secret brute-force** — Crack HS256 secrets against a wordlist
- **Algorithm confusion (RS256→HS256)** — Use the public key as HMAC secret to forge tokens
- **Missing claims** — Flag absent `exp`, `aud`, `iss` claims

## Usage

### API Fuzzer

```bash
pip install -r requirements.txt

# Basic scan with example endpoints
python fuzzer.py https://api.target.com \
  --endpoints endpoints.example.json \
  --token <your_bearer_token> \
  --output findings.json

# Unauthenticated scan
python fuzzer.py https://api.target.com \
  --endpoints endpoints.example.json
```

### JWT Analyzer

```bash
# Analyze token and test against endpoint
python jwt_analyzer.py <JWT_TOKEN> \
  --endpoint https://api.target.com/api/users/me \
  --output jwt-findings.json

# With custom wordlist
python jwt_analyzer.py <JWT_TOKEN> \
  --endpoint https://api.target.com/api/users/me \
  --wordlist secrets.txt

# With RSA public key for algorithm confusion
python jwt_analyzer.py <JWT_TOKEN> \
  --endpoint https://api.target.com/api/users/me \
  --pubkey public.pem
```

### Endpoint definition format

```json
[
  {
    "path": "/api/users/1",
    "method": "GET",
    "checks": ["bola", "exposure"],
    "bola_template": "/api/users/{id}",
    "own_id": 1
  },
  {
    "path": "/api/users/1/profile",
    "method": "PUT",
    "checks": ["mass_assignment"]
  }
]
```

**Available checks:** `exposure`, `mass_assignment`, `bola`, `rate_limit`

## Example output

```
[*] Testing GET /api/users/1
  [CRITICAL] BOLA @ /api/users/3 — ID 3 accessible as user 1

[*] Testing PUT /api/users/1/profile
  [CRITICAL] Mass Assignment @ /api/users/1/profile — accepted: ['is_admin', 'role']

[*] Testing GET /api/users/me
  [HIGH] Excessive Data Exposure @ /api/users/me — ['password_hash', 'auth_token']

============================================================
  Scan complete — 6 endpoint(s), 3 finding(s)
============================================================
```

## Legal notice

This tool is for **authorised security testing only**. Only use against applications you own or have explicit written permission to test.
