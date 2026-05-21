"""
API Security Fuzzer
Discovers mass assignment, excessive data exposure, BOLA, and rate-limit
bypass vulnerabilities across REST API endpoints.
"""

import requests
import json
import time
import argparse
import sys
from dataclasses import dataclass, field, asdict
from typing import List, Optional, Dict, Any
from urllib.parse import urljoin
from pathlib import Path


@dataclass
class ApiFinding:
    severity: str
    vuln_type: str
    endpoint: str
    method: str
    status_code: int
    evidence: str
    description: str
    remediation: str


@dataclass
class FuzzResult:
    target: str
    total_endpoints: int = 0
    findings: List[ApiFinding] = field(default_factory=list)

    def add(self, f: ApiFinding):
        self.findings.append(f)


# ---------------------------------------------------------------------------
# Sensitive data patterns
# ---------------------------------------------------------------------------

SENSITIVE_KEYS = {
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "private_key", "auth_token", "access_token", "refresh_token",
    "credit_card", "card_number", "cvv", "ssn", "social_security",
    "bank_account", "routing_number", "pin", "otp", "session",
    "internal_id", "admin", "role", "is_admin", "is_staff",
    "salary", "dob", "date_of_birth",
}

MASS_ASSIGNMENT_PAYLOADS = [
    {"role": "admin", "is_admin": True, "is_staff": True},
    {"admin": True, "privilege": "superuser"},
    {"balance": 999999, "credits": 999999},
    {"verified": True, "active": True, "approved": True},
]

BOLA_ID_RANGE = list(range(1, 6))  # test IDs 1-5


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class ApiFuzzer:
    def __init__(
        self,
        base_url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: int = 10,
        delay: float = 0.3,
    ):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update(headers or {})
        self.timeout = timeout
        self.delay = delay
        self.result = FuzzResult(target=base_url)

    # --- request helpers ---

    def _get(self, path: str, **kwargs):
        try:
            return self.session.get(
                urljoin(self.base_url + "/", path.lstrip("/")),
                timeout=self.timeout, **kwargs
            )
        except requests.RequestException as e:
            print(f"  [ERR] GET {path}: {e}", file=sys.stderr)
            return None

    def _post(self, path: str, data: dict, **kwargs):
        try:
            return self.session.post(
                urljoin(self.base_url + "/", path.lstrip("/")),
                json=data, timeout=self.timeout, **kwargs
            )
        except requests.RequestException as e:
            print(f"  [ERR] POST {path}: {e}", file=sys.stderr)
            return None

    def _put(self, path: str, data: dict, **kwargs):
        try:
            return self.session.put(
                urljoin(self.base_url + "/", path.lstrip("/")),
                json=data, timeout=self.timeout, **kwargs
            )
        except requests.RequestException as e:
            print(f"  [ERR] PUT {path}: {e}", file=sys.stderr)
            return None

    # --- checks ---

    def check_excessive_data_exposure(self, endpoint: str):
        """Flag responses containing sensitive keys."""
        resp = self._get(endpoint)
        if resp is None or resp.status_code not in (200, 201):
            return
        try:
            body = resp.json()
        except ValueError:
            return

        found_keys = []
        self._find_sensitive_keys(body, found_keys)

        if found_keys:
            self.result.add(ApiFinding(
                severity="HIGH",
                vuln_type="Excessive Data Exposure",
                endpoint=endpoint,
                method="GET",
                status_code=resp.status_code,
                evidence=f"Sensitive fields in response: {found_keys}",
                description="API returns sensitive fields that should not be exposed to the client.",
                remediation="Apply response filtering — only return fields the client is authorised to see. "
                            "Use DTOs / serializer allowlists.",
            ))
            print(f"  [HIGH] Excessive Data Exposure @ {endpoint} — {found_keys}")

        time.sleep(self.delay)

    def check_mass_assignment(self, endpoint: str, method: str = "POST"):
        """Send extra privileged fields and check if they are accepted."""
        for payload in MASS_ASSIGNMENT_PAYLOADS:
            fn = self._post if method == "POST" else self._put
            resp = fn(endpoint, payload)
            if resp is None:
                continue
            if resp.status_code in (200, 201):
                try:
                    body = resp.json()
                    accepted = [k for k in payload if str(body.get(k, "")) == str(payload[k])]
                    if accepted:
                        self.result.add(ApiFinding(
                            severity="CRITICAL",
                            vuln_type="Mass Assignment",
                            endpoint=endpoint,
                            method=method,
                            status_code=resp.status_code,
                            evidence=f"Server accepted and reflected privileged fields: {accepted}",
                            description="Server accepted and persisted privileged fields sent in the request body.",
                            remediation="Explicitly allowlist accepted fields server-side. "
                                        "Never bind request body directly to a model.",
                        ))
                        print(f"  [CRITICAL] Mass Assignment @ {endpoint} — accepted: {accepted}")
                except ValueError:
                    pass
            time.sleep(self.delay)

    def check_bola(self, endpoint_template: str, own_id: int):
        """
        Test Broken Object Level Authorization by accessing other users' objects.
        endpoint_template: e.g. '/api/users/{id}/profile'
        own_id: the ID that belongs to the authenticated user
        """
        for test_id in BOLA_ID_RANGE:
            if test_id == own_id:
                continue
            path = endpoint_template.replace("{id}", str(test_id))
            resp = self._get(path)
            if resp is None:
                continue
            if resp.status_code == 200:
                self.result.add(ApiFinding(
                    severity="CRITICAL",
                    vuln_type="BOLA / IDOR",
                    endpoint=path,
                    method="GET",
                    status_code=resp.status_code,
                    evidence=f"Accessed object with ID={test_id} while authenticated as ID={own_id}",
                    description="Broken Object Level Authorization — authenticated user can access "
                                "resources belonging to other users.",
                    remediation="Validate on every request that the authenticated user owns "
                                "the requested resource. Never rely solely on the client-supplied ID.",
                ))
                print(f"  [CRITICAL] BOLA @ {path} — ID {test_id} accessible as user {own_id}")
            time.sleep(self.delay)

    def check_rate_limiting(self, endpoint: str, method: str = "POST", threshold: int = 20):
        """Send rapid requests and flag if no rate limiting is enforced."""
        fn = self._post if method == "POST" else self._get
        success_count = 0
        for _ in range(threshold):
            resp = fn(endpoint, {"test": "rate-limit-probe"}) if method == "POST" else fn(endpoint)
            if resp and resp.status_code not in (429, 503):
                success_count += 1

        if success_count >= threshold * 0.9:
            self.result.add(ApiFinding(
                severity="MEDIUM",
                vuln_type="Missing Rate Limiting",
                endpoint=endpoint,
                method=method,
                status_code=0,
                evidence=f"{success_count}/{threshold} rapid requests succeeded without 429 response.",
                description="No rate limiting detected — endpoint is vulnerable to brute-force and enumeration.",
                remediation="Implement rate limiting (e.g. express-rate-limit, Spring's BucketBandwidth). "
                            "Return HTTP 429 with Retry-After header.",
            ))
            print(f"  [MEDIUM] No rate limiting @ {endpoint} ({success_count}/{threshold} requests allowed)")

    # --- utilities ---

    def _find_sensitive_keys(self, data: Any, found: list, depth: int = 0):
        if depth > 5:
            return
        if isinstance(data, dict):
            for k, v in data.items():
                if any(s in k.lower() for s in SENSITIVE_KEYS):
                    found.append(k)
                self._find_sensitive_keys(v, found, depth + 1)
        elif isinstance(data, list):
            for item in data[:3]:   # sample first 3 items
                self._find_sensitive_keys(item, found, depth + 1)

    def scan_endpoints(self, endpoints: List[Dict]):
        """
        endpoints: list of dicts with keys:
          path, method, checks (list of: 'exposure', 'mass_assignment', 'bola', 'rate_limit')
          optional: own_id (for BOLA), bola_template
        """
        self.result.total_endpoints = len(endpoints)
        for ep in endpoints:
            path = ep["path"]
            method = ep.get("method", "GET").upper()
            checks = ep.get("checks", ["exposure"])
            print(f"\n[*] Testing {method} {path}")

            if "exposure" in checks:
                self.check_excessive_data_exposure(path)
            if "mass_assignment" in checks:
                self.check_mass_assignment(path, method)
            if "bola" in checks:
                template = ep.get("bola_template", path)
                own_id = ep.get("own_id", 1)
                self.check_bola(template, own_id)
            if "rate_limit" in checks:
                self.check_rate_limiting(path, method)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="API Security Fuzzer")
    parser.add_argument("target", help="Base URL of the API (e.g. https://api.example.com)")
    parser.add_argument("--endpoints", required=True,
                        help="JSON file defining endpoints to test")
    parser.add_argument("--token", help="Bearer token for authenticated requests")
    parser.add_argument("--output", default="api-findings.json",
                        help="Output file for findings (default: api-findings.json)")
    parser.add_argument("--delay", type=float, default=0.3,
                        help="Delay between requests in seconds (default: 0.3)")
    args = parser.parse_args()

    headers = {}
    if args.token:
        headers["Authorization"] = f"Bearer {args.token}"

    fuzzer = ApiFuzzer(args.target, headers=headers, delay=args.delay)

    endpoints = json.loads(Path(args.endpoints).read_text())
    fuzzer.scan_endpoints(endpoints)

    result = fuzzer.result
    print(f"\n{'='*60}")
    print(f"  Scan complete — {result.total_endpoints} endpoint(s), {len(result.findings)} finding(s)")
    print(f"{'='*60}")

    out = {
        "target": result.target,
        "total_endpoints": result.total_endpoints,
        "total_findings": len(result.findings),
        "findings": [asdict(f) for f in result.findings],
    }
    Path(args.output).write_text(json.dumps(out, indent=2))
    print(f"Findings saved to {args.output}")

    critical = sum(1 for f in result.findings if f.severity == "CRITICAL")
    if critical:
        sys.exit(1)


if __name__ == "__main__":
    main()
