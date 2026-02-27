#!/usr/bin/env python3
"""
Export Cloudflare Managed Ruleset and OWASP Core Ruleset rules to CSV / JSON.

This script fetches rules from:
  - Cloudflare Managed Ruleset  (ID: efb7b8c949ac4650a09736fc376e9aee)
  - Cloudflare OWASP Core Ruleset (ID: 4814384a9e5d4991b9815dcfc25d2f1f)

Both base rulesets exist at the Cloudflare account level. The script also
exports the WAF entry-point ruleset for one or more specific zones (--zone) or
for every zone in the account (default when --zone is omitted). The entry-point
ruleset shows which managed rulesets are deployed to a zone and any overrides
(custom actions, disabled rules, OWASP paranoia-level / score-threshold, etc.)
that have been applied.

Prerequisites:
    pip install requests

Authentication:
    Provide a Cloudflare API Token via --token / -t or CLOUDFLARE_API_TOKEN.
    Using an environment variable is preferred so the token does not appear in
    shell history. Legacy Global API Keys (X-Auth-Key) are not supported.

    Required token permissions:
      Account: Firewall Services: Read  — needed to fetch base managed rulesets
      Zone:    Firewall Services: Read  — needed to fetch zone WAF configurations

    If the token only has Zone-level access, use --no-base to skip account-level
    exports, or the script will detect this automatically and warn you.

Usage:
    python3 export_cf_rulesets.py [options]
    Run with --help for full option details and examples.

Output files (timestamped to avoid overwrites):
    cloudflare_managed_ruleset_YYYYMMDD_HHMMSS.{csv,json}
    cloudflare_owasp_ruleset_YYYYMMDD_HHMMSS.{csv,json}
    waf_entrypoint_<zone_name>_YYYYMMDD_HHMMSS.{csv,json}
    waf_entrypoint_all_zones_YYYYMMDD_HHMMSS.{csv,json}
    export_manifest_YYYYMMDD_HHMMSS.json  (always written)

Note on ruleset IDs:
    The Cloudflare Managed Ruleset ID used here (efb7b8c949ac4650a09736fc376e9aee)
    is from the official Cloudflare API documentation. An alternative ID
    (efb7b8c13c01412088691439376e9aee) circulates in some guides but does not
    match the official docs. Update CLOUDFLARE_MANAGED_RULESET_ID if needed.

References:
    https://developers.cloudflare.com/waf/managed-rules/reference/
    https://developers.cloudflare.com/ruleset-engine/rulesets-api/view/
"""

import argparse
import csv
import json
import logging
import os
import re
import sys
import textwrap
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

try:
    import requests
except ImportError:
    print("Error: 'requests' library is not installed.")
    print("       Run: pip install requests")
    sys.exit(1)


# ── Constants ─────────────────────────────────────────────────────────────────
# Static managed ruleset IDs — same across all Cloudflare accounts.
# Source: https://developers.cloudflare.com/waf/managed-rules/reference/
CLOUDFLARE_MANAGED_RULESET_ID: str = "efb7b8c949ac4650a09736fc376e9aee"
CLOUDFLARE_OWASP_RULESET_ID: str = "4814384a9e5d4991b9815dcfc25d2f1f"
CLOUDFLARE_API_BASE: str = "https://api.cloudflare.com/client/v4"
SCRIPT_VERSION: str = "2.0.0"
SEP: str = "─" * 62


# ── Custom exceptions ─────────────────────────────────────────────────────────


class CloudflareExportError(Exception):
    """Base exception for all export errors."""


class TokenValidationError(CloudflareExportError):
    """Raised when the API token is invalid, inactive, or unverifiable."""


class AccountAccessError(CloudflareExportError):
    """Raised when the token lacks account-level access unexpectedly."""


# ── Logging ───────────────────────────────────────────────────────────────────

log: logging.Logger = logging.getLogger("cf_export")


class _LevelFormatter(logging.Formatter):
    """
    Minimal formatter: INFO/DEBUG are emitted as plain text so the output
    looks identical to the original print()-based style. WARNING and ERROR
    are prefixed with their level name so they stand out.
    """

    def format(self, record: logging.LogRecord) -> str:  # noqa: A003
        if record.levelno >= logging.ERROR:
            return f"ERROR: {record.getMessage()}"
        if record.levelno >= logging.WARNING:
            return f"Warning: {record.getMessage()}"
        return record.getMessage()


def _setup_logging(quiet: bool = False, verbose: bool = False) -> None:
    level = logging.WARNING if quiet else logging.DEBUG if verbose else logging.INFO
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(_LevelFormatter())
    log.addHandler(handler)
    log.setLevel(level)


# ── CLI ───────────────────────────────────────────────────────────────────────


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="export_cf_rulesets.py",
        description=(
            "Export Cloudflare WAF Managed Ruleset and OWASP Core Ruleset "
            "rules to CSV and/or JSON files."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            environment variables (used as fallback when flags are omitted):
              CLOUDFLARE_API_TOKEN   Cloudflare API token
              CLOUDFLARE_ACCOUNT_ID  Cloudflare Account ID
              CLOUDFLARE_ZONE_ID     Cloudflare Zone ID (single zone)

            examples:
              # All zones — credentials from environment variables:
              python3 export_cf_rulesets.py

              # All zones — credentials via CLI flags:
              python3 export_cf_rulesets.py -t <token> -a <account-id>

              # Two specific zones:
              python3 export_cf_rulesets.py -a <account-id> -z <zone-id-1> <zone-id-2>

              # Zone overrides only (skip 700+ base rules), JSON output:
              python3 export_cf_rulesets.py -a <account-id> --no-base --format json

              # Write output to a directory, suppress progress messages:
              python3 export_cf_rulesets.py -a <account-id> -o ./reports --quiet

              # Show detailed API debug output:
              python3 export_cf_rulesets.py -a <account-id> --verbose
        """),
    )

    parser.add_argument(
        "--token",
        "-t",
        metavar="TOKEN",
        help=(
            "Cloudflare API token. "
            "Overrides CLOUDFLARE_API_TOKEN. "
            "Prefer the environment variable to avoid the token appearing in shell history."
        ),
    )
    parser.add_argument(
        "--account",
        "-a",
        metavar="ACCOUNT_ID",
        help=(
            "Cloudflare Account ID. Required. "
            "Used to fetch base managed rulesets and to enumerate zones when "
            "--zone is not specified. Overrides CLOUDFLARE_ACCOUNT_ID."
        ),
    )
    parser.add_argument(
        "--zone",
        "--zones",
        "-z",
        metavar="ZONE_ID",
        dest="zones",
        nargs="+",
        help=(
            "One or more Cloudflare Zone IDs. When provided, only the WAF "
            "entry-point ruleset(s) for those specific zones are exported. "
            "When omitted, all zones under the account are processed. "
            "Overrides CLOUDFLARE_ZONE_ID."
        ),
    )
    parser.add_argument(
        "--no-base",
        action="store_true",
        help=(
            "Skip exporting the account-level base managed rulesets "
            "(Cloudflare Managed Ruleset and OWASP Core Ruleset). "
            "Useful when you only need zone-level override data, "
            "or when the token has zone-only permissions."
        ),
    )
    parser.add_argument(
        "--format",
        choices=["csv", "json", "both"],
        default="csv",
        metavar="{csv,json,both}",
        help=(
            "Output format: csv (default) — flat spreadsheet; "
            "json — nested API objects; "
            "both — writes both file types."
        ),
    )
    parser.add_argument(
        "--output",
        "-o",
        metavar="DIR",
        default=".",
        help="Directory to write output files (default: current directory).",
    )

    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help=(
            "Suppress progress output. "
            "Only warnings, errors, and output filenames are printed."
        ),
    )
    verbosity.add_argument(
        "--verbose",
        action="store_true",
        help="Print debug-level details including raw API response metadata.",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {SCRIPT_VERSION}",
    )

    return parser.parse_args()


# ── API helpers ───────────────────────────────────────────────────────────────


def _build_headers(api_token: str) -> Dict[str, str]:
    return {
        "Authorization": f"Bearer {api_token}",
        "Content-Type": "application/json",
    }


def _api_get(
    url: str,
    api_token: str,
    params: Optional[Dict[str, Any]] = None,
    quiet_on: Optional[set] = None,
) -> Optional[Dict[str, Any]]:
    """
    Perform a GET request against the Cloudflare API.

    Returns the full parsed response dict on success, or None on any error.
    Callers extract .get("result") / .get("result_info") as needed.

    quiet_on: set of HTTP status codes whose API errors are suppressed.
              Useful for expected 404s (e.g. zone with no WAF deployed).
    """
    log.debug(f"GET {url}" + (f"  params={params}" if params else ""))
    try:
        resp = requests.get(
            url,
            headers=_build_headers(api_token),
            params=params,
            timeout=30,
        )
        data: Dict[str, Any] = resp.json()
    except requests.exceptions.Timeout:
        log.error(f"Request timed out — {url}")
        return None
    except requests.exceptions.RequestException as exc:
        log.error(str(exc))
        return None

    if not data.get("success"):
        if quiet_on is None or resp.status_code not in quiet_on:
            log.error(f"API error ({resp.status_code}): {data.get('errors', [])}")
        return None

    log.debug(f"  → {resp.status_code} OK")
    return data


# ── Token validation ──────────────────────────────────────────────────────────


def _try_verify_endpoint(
    url: str, api_token: str
) -> Tuple[Optional[int], Dict[str, Any]]:
    """
    Call a Cloudflare token-verify endpoint and return (http_status, json_body).
    Returns (None, {}) on network / timeout errors.
    """
    try:
        resp = requests.get(url, headers=_build_headers(api_token), timeout=30)
        return resp.status_code, resp.json()
    except requests.exceptions.Timeout:
        log.warning(f"Request timed out: {url}")
        return None, {}
    except requests.exceptions.RequestException as exc:
        log.warning(f"Request failed ({exc}): {url}")
        return None, {}


def validate_token(api_token: str, account_id: str) -> Dict[str, Any]:
    """
    Validate the API token and determine its access scope.

    Cloudflare issues two Bearer token types that each have a dedicated
    verification endpoint:

      User API Token    — created per-user at dash.cloudflare.com/profile/api-tokens
                          Verify: GET /user/tokens/verify
                          Requires 'User: API Tokens: Read' to call its own endpoint.

      Account API Token — created at the account level (Account > API Tokens)
                          Verify: GET /accounts/{account_id}/tokens/verify
                          Requires 'Account: API Tokens: Read'.

    Both use Bearer authentication. Legacy Global API Keys (X-Auth-Key +
    X-Auth-Email headers) are NOT supported by this script.

    Verification strategy (tried in order):
      1. GET /user/tokens/verify
           200 → User token, confirmed active.
           401/403 → Try account endpoint next.
      2. GET /accounts/{account_id}/tokens/verify
           200 → Account token, confirmed active.
           401/403 → Token type confirmed but lacks self-verify permission;
                     treat as valid and continue (downstream calls will
                     surface real permission problems).
      3. If both endpoints return 401, the token is likely invalid. A final
         probe of GET /accounts/{account_id} confirms whether the token can
         do anything at all. Hard-fail only if that also fails.

    After verification, the function probes account-level WAF access via
    GET /accounts/{account_id} to determine whether base managed ruleset
    exports are possible:
      200 OK  → Account-scoped: base ruleset export is available.
      403/404 → Zone-scoped only: --no-base is auto-enabled.

    Returns a dict with token metadata and access flags.
    Raises TokenValidationError only when the token is definitively invalid.
    """
    log.info(f"\n{SEP}")
    log.info("Validating API token...")

    token_id: str = "unknown"
    status: str = "unverified"
    token_type: str = "unknown"

    user_url = f"{CLOUDFLARE_API_BASE}/user/tokens/verify"
    account_url = f"{CLOUDFLARE_API_BASE}/accounts/{account_id}/tokens/verify"

    # ── Step 1: try the User token endpoint ───────────────────────────────
    u_code, u_data = _try_verify_endpoint(user_url, api_token)
    log.debug(f"  /user/tokens/verify → HTTP {u_code}")

    if u_code == 200 and u_data.get("success"):
        result = u_data.get("result", {})
        token_id = result.get("id", "unknown")
        status = result.get("status", "unknown")
        token_type = "user"
        if status != "active":
            raise TokenValidationError(
                f"User API token status is '{status}' (expected 'active'). "
                "Reactivate or regenerate it at "
                "https://dash.cloudflare.com/profile/api-tokens"
            )

    else:
        # ── Step 2: try the Account token endpoint ────────────────────────
        a_code, a_data = _try_verify_endpoint(account_url, api_token)
        log.debug(f"  /accounts/.../tokens/verify → HTTP {a_code}")

        if a_code == 200 and a_data.get("success"):
            result = a_data.get("result", {})
            token_id = result.get("id", "unknown")
            status = result.get("status", "unknown")
            token_type = "account"
            if status != "active":
                raise TokenValidationError(
                    f"Account API token status is '{status}' (expected 'active'). "
                    "Reactivate or regenerate it in Account > API Tokens."
                )

        elif a_code in (401, 403) or u_code in (401, 403):
            # Token exists but lacks self-verify permission on both endpoints.
            # Not a hard failure — warn and let downstream calls reveal real issues.
            log.warning(
                f"Token cannot self-verify "
                f"(user endpoint: HTTP {u_code}, account endpoint: HTTP {a_code}). "
                "The token may still be valid for WAF operations. Continuing."
            )

        else:
            # Both endpoints failed in an unexpected way (network errors, 5xx, etc.)
            # Fall through to the account-probe safety net below.
            log.warning(
                f"Both token verification endpoints returned unexpected responses "
                f"(user: HTTP {u_code}, account: HTTP {a_code}). "
                "Attempting account-level probe as final check."
            )

    # ── Step 3: safety-net probe — confirm the token works at all ─────────
    # Also used to determine account-level WAF access scope.
    if token_id == "unknown" and status == "unverified":
        # We haven't confirmed the token is valid yet. Probe account access.
        acct_probe = _api_get(
            f"{CLOUDFLARE_API_BASE}/accounts/{account_id}",
            api_token,
            quiet_on={403, 404},
        )
        if acct_probe is None:
            raise TokenValidationError(
                "Token appears to be invalid — all verification endpoints and "
                "the account probe returned errors. "
                "Ensure you are using a valid Cloudflare API Token (Bearer). "
                "Legacy Global API Keys (X-Auth-Key + X-Auth-Email) are not "
                "supported — create a scoped API Token at "
                "https://dash.cloudflare.com/profile/api-tokens"
            )
        log.warning("Token verified via account probe (self-verify not available).")
        has_account_access = True
    else:
        # Token identity confirmed above. Now separately probe account WAF access.
        acct_probe = _api_get(
            f"{CLOUDFLARE_API_BASE}/accounts/{account_id}",
            api_token,
            quiet_on={403, 404},
        )
        has_account_access = acct_probe is not None

    # ── Report results ────────────────────────────────────────────────────
    if token_id != "unknown":
        log.info(f"  Token ID : {token_id}")
    if status != "unverified":
        log.info(f"  Status   : {status}")
    if token_type != "unknown":
        log.info(f"  Type     : {token_type} API token")

    if has_account_access:
        log.info("  Scope    : Account-level access confirmed")
    else:
        log.warning(
            f"Token cannot read account {account_id} — it appears to be "
            "zone-scoped only. Base managed ruleset exports will be skipped "
            "automatically. To export base rulesets, grant "
            "'Account: Firewall Services: Read' to the token, or pass "
            "--no-base to suppress this warning."
        )

    return {
        "token_id": token_id,
        "token_type": token_type,
        "status": status,
        "has_account_access": has_account_access,
    }


# ── Ruleset / zone fetchers ───────────────────────────────────────────────────


def fetch_account_ruleset(
    api_token: str, account_id: str, ruleset_id: str
) -> Optional[Dict[str, Any]]:
    """Fetch a managed ruleset at the account level. Returns the ruleset dict."""
    data = _api_get(
        f"{CLOUDFLARE_API_BASE}/accounts/{account_id}/rulesets/{ruleset_id}",
        api_token,
    )
    return data["result"] if data else None


def fetch_zone(api_token: str, zone_id: str) -> Optional[Dict[str, Any]]:
    """Fetch zone details by ID. Returns the zone dict."""
    data = _api_get(f"{CLOUDFLARE_API_BASE}/zones/{zone_id}", api_token)
    return data["result"] if data else None


def fetch_zone_waf_entrypoint(api_token: str, zone_id: str) -> Optional[Dict[str, Any]]:
    """
    Fetch the WAF managed-rules entry-point ruleset for a zone.

    Returns the ruleset dict containing execute rules that deploy managed
    rulesets to this zone, along with any zone-level overrides.
    Returns None if managed rulesets have not been deployed to this zone (404).
    """
    url = (
        f"{CLOUDFLARE_API_BASE}/zones/{zone_id}"
        "/rulesets/phases/http_request_firewall_managed/entrypoint"
    )
    # 404 is expected for zones where managed rulesets have not been deployed.
    data = _api_get(url, api_token, quiet_on={404})
    return data["result"] if data else None


def list_account_zones(api_token: str, account_id: str) -> List[Dict[str, Any]]:
    """Return all zone dicts for an account, handling pagination."""
    zones: List[Dict[str, Any]] = []
    page = 1
    per_page = 50

    while True:
        data = _api_get(
            f"{CLOUDFLARE_API_BASE}/zones",
            api_token,
            params={"account.id": account_id, "per_page": per_page, "page": page},
        )
        if not data:
            break

        batch: List[Dict[str, Any]] = data.get("result") or []
        zones.extend(batch)

        result_info: Dict[str, Any] = data.get("result_info") or {}
        total_count: int = result_info.get("total_count", 0)

        if not batch or len(zones) >= total_count:
            break
        page += 1

    return zones


# ── Transformation ────────────────────────────────────────────────────────────


def flatten_rule(rule: Dict[str, Any]) -> Dict[str, Any]:
    """
    Convert a nested Cloudflare rule object into a flat dict for CSV export.

    Zone context keys (zone_id, zone_name) are extracted automatically when
    present — process_zone embeds them directly into each rule dict, so
    flatten_rule works identically for both base-ruleset and zone exports
    without requiring a separate parameter.

    action_parameters and overrides are both decomposed into individual named
    columns and also preserved verbatim as raw JSON for auditing.

    Rule object reference:
        https://developers.cloudflare.com/ruleset-engine/rulesets-api/json-object/
    """
    flat: Dict[str, Any] = {}

    # Zone context — present only when rule was enriched by process_zone.
    zone_id: str = str(rule.get("zone_id", "") or "")
    zone_name: str = str(rule.get("zone_name", "") or "")
    if zone_id or zone_name:
        flat["zone_id"] = zone_id
        flat["zone_name"] = zone_name

    # ── Core / top-level fields ───────────────────────────────────────────
    flat.update(
        {
            "id": rule.get("id", ""),
            "version": rule.get("version", ""),
            "ref": rule.get("ref", ""),
            "description": rule.get("description", ""),
            "action": rule.get("action", ""),
            "expression": rule.get("expression", ""),
            "enabled": rule.get("enabled", ""),
            "last_updated": rule.get("last_updated", ""),
            # score_threshold: OWASP-specific field on the final anomaly-score rule.
            "score_threshold": rule.get("score_threshold", ""),
        }
    )

    # ── categories (array → semicolon-separated string) ───────────────────
    flat["categories"] = "; ".join(rule.get("categories") or [])

    # ── action_parameters ─────────────────────────────────────────────────
    ap: Dict[str, Any] = rule.get("action_parameters") or {}
    flat["ap_id"] = ap.get("id", "")  # Target managed ruleset ID
    flat["ap_ruleset"] = ap.get("ruleset", "")  # "current" or explicit ref
    flat["ap_version"] = ap.get("version", "")  # "latest" or pinned version
    flat["ap_uri"] = json.dumps(ap["uri"]) if ap.get("uri") else ""
    flat["ap_headers"] = json.dumps(ap["headers"]) if ap.get("headers") else ""

    # ── overrides (nested inside action_parameters) ───────────────────────
    overrides: Dict[str, Any] = ap.get("overrides") or {}
    flat["override_action"] = overrides.get("action", "")
    flat["override_enabled"] = overrides.get("enabled", "")
    flat["override_sensitivity_level"] = overrides.get("sensitivity_level", "")

    rule_overrides: List[Any] = overrides.get("rules") or []
    flat["override_rules_count"] = len(rule_overrides) if rule_overrides else 0
    flat["override_rules"] = json.dumps(rule_overrides) if rule_overrides else ""

    cat_overrides: List[Any] = overrides.get("categories") or []
    flat["override_categories"] = json.dumps(cat_overrides) if cat_overrides else ""

    # Full action_parameters as raw JSON (preserves any future/unknown fields).
    flat["action_parameters_raw"] = json.dumps(ap) if ap else ""

    return flat


# ── CSV / JSON export ─────────────────────────────────────────────────────────

# Canonical column order for base managed ruleset CSVs (no zone context).
# Any keys not listed here are appended alphabetically at the end.
BASE_COLUMNS: List[str] = [
    "id",
    "version",
    "ref",
    "description",
    "action",
    "expression",
    "enabled",
    "score_threshold",
    "categories",
    "last_updated",
    "ap_id",
    "ap_ruleset",
    "ap_version",
    "ap_uri",
    "ap_headers",
    "override_action",
    "override_enabled",
    "override_sensitivity_level",
    "override_rules_count",
    "override_rules",
    "override_categories",
    "action_parameters_raw",
]

# Zone entry-point CSVs prepend zone_id and zone_name.
ZONE_COLUMNS: List[str] = ["zone_id", "zone_name"] + BASE_COLUMNS


def _safe_filename(name: str) -> str:
    """
    Sanitize a string for safe use as a filename component.

    Replaces any character that is not alphanumeric, a hyphen, or an
    underscore with an underscore, then strips leading/trailing underscores.
    Falls back to 'unnamed' if the result is empty.
    """
    return re.sub(r"[^\w\-]", "_", name).strip("_") or "unnamed"


def export_to_csv(rows: List[Dict[str, Any]], filepath: str) -> int:
    """
    Write flat rule dicts to a CSV file.

    Detects whether zone context columns (zone_id / zone_name) are present
    by inspecting the first row, then selects the appropriate canonical column
    order automatically — no caller-supplied flag required.

    Returns the number of rows written.
    """
    if not rows:
        return 0

    has_zone_cols = bool(rows[0].get("zone_id") or rows[0].get("zone_name"))
    canonical = ZONE_COLUMNS if has_zone_cols else BASE_COLUMNS
    extra_keys = sorted({k for row in rows for k in row} - set(canonical))
    columns = canonical + extra_keys

    with open(filepath, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh, fieldnames=columns, extrasaction="ignore", restval=""
        )
        writer.writeheader()
        writer.writerows(rows)

    return len(rows)


def export_to_json(rules: List[Dict[str, Any]], filepath: str) -> int:
    """
    Write rule dicts to a JSON file as a pretty-printed array.

    For base rulesets these are the original nested API objects.
    For zone exports zone_id and zone_name are embedded in each object.

    Returns the number of items written.
    """
    if not rules:
        return 0
    with open(filepath, "w", encoding="utf-8") as fh:
        json.dump(rules, fh, indent=2, default=str)
    return len(rules)


def _write_outputs(
    rules: List[Dict[str, Any]],
    output_dir: str,
    stem: str,
    fmt: str,
) -> Tuple[int, List[str]]:
    """
    Write rules to the requested output format(s).

    rules: original (possibly zone-enriched) API rule dicts.
    stem:  filename without extension, e.g. 'cloudflare_managed_ruleset_20260227'.
    fmt:   'csv', 'json', or 'both'.

    Returns (row_count, list_of_created_filenames).
    """
    count = len(rules)
    files: List[str] = []

    if fmt in ("csv", "both"):
        path = os.path.join(output_dir, f"{stem}.csv")
        export_to_csv([flatten_rule(r) for r in rules], path)
        files.append(os.path.basename(path))
        log.info(f"  CSV  : {count} rule(s) → {path}")

    if fmt in ("json", "both"):
        path = os.path.join(output_dir, f"{stem}.json")
        export_to_json(rules, path)
        files.append(os.path.basename(path))
        log.info(f"  JSON : {count} rule(s) → {path}")

    return count, files


# ── Section helpers ───────────────────────────────────────────────────────────


def export_base_rulesets(
    api_token: str,
    account_id: str,
    output_dir: str,
    timestamp: str,
    fmt: str,
) -> Tuple[List[Dict[str, Any]], bool]:
    """
    Fetch the Cloudflare Managed Ruleset and OWASP Core Ruleset at the
    account level and write them to the requested format(s).

    Returns (manifest_entries, had_errors).
    """
    rulesets = [
        {
            "label": "Cloudflare Managed Ruleset",
            "id": CLOUDFLARE_MANAGED_RULESET_ID,
            "stem": f"cloudflare_managed_ruleset_{timestamp}",
        },
        {
            "label": "Cloudflare OWASP Core Ruleset",
            "id": CLOUDFLARE_OWASP_RULESET_ID,
            "stem": f"cloudflare_owasp_ruleset_{timestamp}",
        },
    ]

    manifest_entries: List[Dict[str, Any]] = []
    had_errors = False

    for rs in rulesets:
        log.info(f"\n{SEP}")
        log.info(f"Fetching : {rs['label']}")
        log.info(f"  ID     : {rs['id']}")

        ruleset = fetch_account_ruleset(api_token, account_id, rs["id"])
        if not ruleset:
            log.error(f"Failed to retrieve {rs['label']} — skipping.")
            had_errors = True
            continue

        log.info(f"  Name   : {ruleset.get('name', 'N/A')}")
        log.info(f"  Version: {ruleset.get('version', 'N/A')}")
        log.info(f"  Phase  : {ruleset.get('phase', 'N/A')}")
        log.info(f"  Updated: {ruleset.get('last_updated', 'N/A')}")

        rules: List[Dict[str, Any]] = ruleset.get("rules") or []
        log.info(f"  Rules  : {len(rules)} found")

        if not rules:
            log.warning(f"No rules returned for {rs['label']}.")
            continue

        count, files = _write_outputs(rules, output_dir, rs["stem"], fmt)
        manifest_entries.append(
            {
                "type": "base_ruleset",
                "name": rs["label"],
                "ruleset_id": rs["id"],
                "ruleset_version": str(ruleset.get("version", "")),
                "ruleset_updated": ruleset.get("last_updated", ""),
                "row_count": count,
                "files": files,
            }
        )

    return manifest_entries, had_errors


def process_zone(api_token: str, zone_id: str, zone_name: str) -> List[Dict[str, Any]]:
    """
    Fetch WAF entry-point rules for one zone.

    Returns a list of rule dicts enriched with 'zone_id' and 'zone_name',
    ready for either flatten_rule() → CSV or direct JSON serialisation.
    Returns an empty list if the zone has no WAF managed rules deployed.
    """
    entrypoint = fetch_zone_waf_entrypoint(api_token, zone_id)
    if not entrypoint:
        log.warning(f"    No WAF entry-point found for {zone_name} ({zone_id}).")
        return []

    ep_rules: List[Dict[str, Any]] = entrypoint.get("rules") or []
    log.info(
        f"    Entry-point v{entrypoint.get('version', '?')}: {len(ep_rules)} rule(s)"
    )

    # Embed zone context so both CSV and JSON writers have access to it.
    return [{"zone_id": zone_id, "zone_name": zone_name, **r} for r in ep_rules]


# ── Manifest ──────────────────────────────────────────────────────────────────


def write_manifest(
    output_dir: str,
    timestamp: str,
    account_id: str,
    token_info: Dict[str, Any],
    zone_filter: Optional[List[str]],
    no_base: bool,
    fmt: str,
    exports: List[Dict[str, Any]],
    had_errors: bool,
) -> str:
    """
    Write a JSON manifest file summarising the export run.

    The manifest records what was exported, which files were created, and
    metadata about the token and options used — useful for audit trails and
    automated pipelines.

    Returns the manifest filepath.
    """
    total_rows = sum(e.get("row_count", 0) for e in exports)

    manifest: Dict[str, Any] = {
        "schema_version": "1",
        "script_version": SCRIPT_VERSION,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "timestamp": timestamp,
        "account_id": account_id,
        "token_id": token_info.get("token_id", ""),
        "token_scope": "account" if token_info.get("has_account_access") else "zone",
        "options": {
            "no_base": no_base,
            "format": fmt,
            "zone_filter": zone_filter,
        },
        "summary": {
            "total_exports": len(exports),
            "total_rows": total_rows,
            "had_errors": had_errors,
        },
        "exports": exports,
    }

    filepath = os.path.join(output_dir, f"export_manifest_{timestamp}.json")
    with open(filepath, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)

    log.info(f"  Manifest : {filepath}")
    return filepath


# ── Main ──────────────────────────────────────────────────────────────────────


def main() -> int:
    """
    Entry point. Returns an exit code: 0 on full success, 1 if any error
    or warning occurred (e.g. a ruleset could not be fetched, a zone had no
    WAF entry-point when explicitly requested). This makes the script safe
    to use in CI/CD pipelines that check $?.
    """
    args = parse_args()
    _setup_logging(quiet=args.quiet, verbose=args.verbose)

    # CLI flags take precedence over environment variables.
    api_token: Optional[str] = args.token or os.environ.get("CLOUDFLARE_API_TOKEN")
    account_id: Optional[str] = args.account or os.environ.get("CLOUDFLARE_ACCOUNT_ID")
    output_dir: str = args.output
    fmt: str = args.format
    no_base: bool = args.no_base

    # --zone / --zones accepts 1-N ids; fall back to CLOUDFLARE_ZONE_ID (single).
    _env_zone = os.environ.get("CLOUDFLARE_ZONE_ID")
    zone_ids: Optional[List[str]] = args.zones or ([_env_zone] if _env_zone else None)

    # ── Validate required inputs ──────────────────────────────────────────
    input_errors: List[str] = []
    if not api_token:
        input_errors.append(
            "API token is required — use --token / -t or set CLOUDFLARE_API_TOKEN."
        )
    if not account_id:
        input_errors.append(
            "Account ID is required — use --account / -a or set CLOUDFLARE_ACCOUNT_ID."
        )
    if input_errors:
        for msg in input_errors:
            print(f"Error: {msg}", file=sys.stderr)
        print("\nRun with --help for usage information.", file=sys.stderr)
        return 1

    # At this point both are guaranteed non-None; assert to satisfy the type checker.
    assert api_token is not None
    assert account_id is not None

    # ── Prepare output directory ──────────────────────────────────────────
    if output_dir != ".":
        os.makedirs(output_dir, exist_ok=True)
        log.info(f"Output directory: {output_dir}")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    had_errors = False
    all_entries: List[Dict[str, Any]] = []
    token_info: Dict[str, Any] = {}

    # ── Token pre-validation ──────────────────────────────────────────────
    try:
        token_info = validate_token(api_token, account_id)
    except TokenValidationError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    # If the token is zone-scoped and the caller didn't pass --no-base,
    # auto-enable it so the script continues gracefully.
    if not token_info["has_account_access"] and not no_base:
        log.warning("Auto-enabling --no-base (token has zone-level access only).")
        no_base = True

    # ── Step 1: Base managed rulesets (account level) ─────────────────────
    if not no_base:
        entries, errors = export_base_rulesets(
            api_token,
            account_id,
            output_dir,
            timestamp,
            fmt,
        )
        all_entries.extend(entries)
        if errors:
            had_errors = True
    else:
        log.info(f"\n{SEP}")
        log.info("Skipping base managed ruleset export (--no-base).")

    # ── Step 2: Zone WAF entry-point rulesets ─────────────────────────────
    log.info(f"\n{SEP}")

    if zone_ids:
        # ── Specific zone(s) mode ─────────────────────────────────────────
        log.info(f"Zone mode — processing {len(zone_ids)} zone(s).")

        for zone_id in zone_ids:
            log.info(f"\n  Zone ID : {zone_id}")

            zone = fetch_zone(api_token, zone_id)
            zone_name = zone["name"] if zone else zone_id
            log.info(f"  Name    : {zone_name}")

            zone_rules = process_zone(api_token, zone_id, zone_name)
            if zone_rules:
                stem = f"waf_entrypoint_{_safe_filename(zone_name)}_{timestamp}"
                count, files = _write_outputs(zone_rules, output_dir, stem, fmt)
                all_entries.append(
                    {
                        "type": "zone_entrypoint",
                        "zone_id": zone_id,
                        "zone_name": zone_name,
                        "row_count": count,
                        "files": files,
                    }
                )
            else:
                log.warning(f"  No WAF entry-point rules found for zone {zone_name}.")
                had_errors = True

    else:
        # ── All-zones mode ────────────────────────────────────────────────
        log.info(f"Account mode — listing all zones for account: {account_id}")

        zones = list_account_zones(api_token, account_id)
        log.info(f"  Found {len(zones)} zone(s).")

        if not zones:
            log.warning("No zones found in this account.")
            had_errors = True
        else:
            all_zone_rules: List[Dict[str, Any]] = []
            for i, zone in enumerate(zones, 1):
                zname = zone.get("name", zone["id"])
                log.info(f"  [{i:>3}/{len(zones)}] {zname} ({zone['id']})")
                rules = process_zone(api_token, zone["id"], zname)
                all_zone_rules.extend(rules)

            if all_zone_rules:
                stem = f"waf_entrypoint_all_zones_{timestamp}"
                count, files = _write_outputs(all_zone_rules, output_dir, stem, fmt)
                all_entries.append(
                    {
                        "type": "zone_entrypoint",
                        "zone_id": "all",
                        "zone_name": "all_zones",
                        "zone_count": len(zones),
                        "row_count": count,
                        "files": files,
                    }
                )
            else:
                log.warning(
                    "No WAF entry-point rules found across any zones. "
                    "Ensure managed rulesets have been deployed in the Cloudflare dashboard."
                )

    # ── Manifest ──────────────────────────────────────────────────────────
    log.info(f"\n{SEP}")
    write_manifest(
        output_dir=output_dir,
        timestamp=timestamp,
        account_id=account_id,
        token_info=token_info,
        zone_filter=zone_ids,
        no_base=no_base,
        fmt=fmt,
        exports=all_entries,
        had_errors=had_errors,
    )

    status_note = (
        " (completed with warnings/errors — check manifest)" if had_errors else ""
    )
    log.info(SEP)
    log.info(f"Done.{status_note}")

    return 1 if had_errors else 0


if __name__ == "__main__":
    sys.exit(main())
