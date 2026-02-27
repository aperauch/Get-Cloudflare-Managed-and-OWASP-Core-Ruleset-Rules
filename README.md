# Cloudflare WAF Managed Rulesets Exporter

A Python 3 script that exports Cloudflare WAF Managed Ruleset rules to CSV and/or JSON files via the Cloudflare API.

## What it exports

By default the script exports the two base managed rulesets (account-level, read-only):

| Output file | Contents |
|---|---|
| `cloudflare_managed_ruleset_YYYYMMDD_HHMMSS.{csv,json}` | All 700+ rules in the Cloudflare Managed Ruleset |
| `cloudflare_owasp_ruleset_YYYYMMDD_HHMMSS.{csv,json}` | All 170+ rules in the Cloudflare OWASP Core Ruleset |

It also exports WAF **entry-point** rulesets, which show how the managed rulesets are deployed to your zone(s) and any overrides you have configured (custom actions, disabled rules, OWASP paranoia level, score threshold, etc.):

| Output file | Contents |
|---|---|
| `waf_entrypoint_<zone_name>_YYYYMMDD_HHMMSS.{csv,json}` | WAF configuration for one or more specific zones (`--zone`) |
| `waf_entrypoint_all_zones_YYYYMMDD_HHMMSS.{csv,json}` | WAF configuration for every zone in the account (default) |

A manifest file is always written alongside the export files:

| Output file | Contents |
|---|---|
| `export_manifest_YYYYMMDD_HHMMSS.json` | Audit record: token metadata, options used, files created, row counts, error flag |

> Zones that have not yet had a managed ruleset deployed will be skipped with a warning.

All output files are timestamped, so repeated runs do not overwrite previous exports.

---

## Prerequisites

- Python 3.8 or later
- The `requests` library

```bash
pip install requests
```

---

## Authentication

You need a Cloudflare API token with the following minimum permissions:

| Permission | Level | Access |
|---|---|---|
| Account WAF | Account | Read |
| Zone WAF | Zone | Read |

If you only need zone-level overrides (not the base rule catalog), a token with **Zone WAF: Read** is sufficient — use `--no-base` to skip the account-level exports.

**To create an API token:**

1. Log in to the [Cloudflare dashboard](https://dash.cloudflare.com/profile/api-tokens).
2. Go to **My Profile** → **API Tokens** → **Create Token**.
3. Use the **Read all resources** template or create a custom token with the permissions above.

> **Security note:** Pass the token via the `CLOUDFLARE_API_TOKEN` environment variable rather than the `--token` flag to avoid it appearing in shell history or process listings.

---

## Finding your Account ID and Zone ID

**Account ID**

1. Log in to the [Cloudflare dashboard](https://dash.cloudflare.com).
2. Click on any domain.
3. In the right-hand sidebar, scroll down to find **Account ID**.

**Zone ID**

1. Log in to the [Cloudflare dashboard](https://dash.cloudflare.com).
2. Select the domain (zone) you want.
3. In the right-hand sidebar, scroll down to find **Zone ID**.

Both IDs can also be retrieved via the API:
```bash
# List accounts
curl "https://api.cloudflare.com/client/v4/accounts" \
  -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN"

# List zones
curl "https://api.cloudflare.com/client/v4/zones?account.id=<ACCOUNT_ID>" \
  -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN"
```

---

## Usage

```
python3 export_cf_rulesets.py [options]

options:
  -h, --help                    Show help and exit
  --version                     Show script version and exit
  --token,   -t TOKEN           Cloudflare API token
  --account, -a ACCOUNT_ID      Cloudflare Account ID
  --zone,    -z ZONE_ID [...]   One or more Zone IDs (space-separated)
  --no-base                     Skip account-level base ruleset exports
  --format   {csv,json,both}    Output format (default: csv)
  --output,  -o DIR             Output directory (default: current directory)
  --quiet,   -q                 Suppress progress output (warnings/errors still shown)
  --verbose                     Show debug-level API details
```

CLI flags take precedence over environment variables when both are supplied.

### Environment variables (fallback)

```bash
export CLOUDFLARE_API_TOKEN="your-api-token"
export CLOUDFLARE_ACCOUNT_ID="your-account-id"
export CLOUDFLARE_ZONE_ID="your-zone-id"   # optional — single zone
```

---

## Examples

**All zones — credentials from environment variables:**
```bash
export CLOUDFLARE_API_TOKEN="your-api-token"
export CLOUDFLARE_ACCOUNT_ID="your-account-id"
python3 export_cf_rulesets.py
```

**All zones — credentials via CLI flags:**
```bash
python3 export_cf_rulesets.py \
  --token your-api-token \
  --account your-account-id
```

**Two specific zones:**
```bash
python3 export_cf_rulesets.py \
  --account your-account-id \
  --zone zone-id-1 zone-id-2
```

**Zone overrides only — skip 700+ base rules, write JSON:**
```bash
python3 export_cf_rulesets.py \
  --account your-account-id \
  --no-base \
  --format json
```

**Write both CSV and JSON to a specific directory, suppress progress:**
```bash
python3 export_cf_rulesets.py \
  --account your-account-id \
  --format both \
  --output ./reports/2026-02-27 \
  --quiet
```

**Show detailed API debug output:**
```bash
python3 export_cf_rulesets.py \
  --account your-account-id \
  --verbose
```

**Show help:**
```bash
python3 export_cf_rulesets.py --help
```

---

## Output formats

### CSV (`--format csv`, default)

Flat spreadsheet — every nested API field is expanded into its own column. Best for opening in Excel / Google Sheets or importing into a SIEM.

### JSON (`--format json`)

Nested API objects as returned by Cloudflare, with `zone_id` and `zone_name` embedded in each rule for zone exports. Best for programmatic processing or archival.

### Both (`--format both`)

Writes `.csv` and `.json` files with the same stem, e.g.:
```
cloudflare_managed_ruleset_20260227_120000.csv
cloudflare_managed_ruleset_20260227_120000.json
```

---

## Manifest file

Every run writes `export_manifest_YYYYMMDD_HHMMSS.json` regardless of `--format`. It records:

```json
{
  "schema_version": "1",
  "script_version": "2.0.0",
  "exported_at": "2026-02-27T12:00:00+00:00",
  "account_id": "...",
  "token_id": "...",
  "token_scope": "account",
  "options": {
    "no_base": false,
    "format": "csv",
    "zone_filter": null
  },
  "summary": {
    "total_exports": 3,
    "total_rows": 923,
    "had_errors": false
  },
  "exports": [...]
}
```

The manifest is useful for audit trails, CI/CD pipelines, and verifying that all expected exports were produced.

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All exports completed successfully |
| `1` | One or more errors or warnings occurred (invalid token, missing ruleset, zone with no WAF deployed when explicitly requested, etc.) |

Suitable for use in CI/CD pipelines: `python3 export_cf_rulesets.py && echo "OK"`.

---

## CSV columns

All CSV files share the same column schema. Zone entry-point files also include `zone_id` and `zone_name` as the first two columns.

| Column | Description |
|---|---|
| `zone_id` | Cloudflare Zone ID *(zone exports only)* |
| `zone_name` | Zone hostname *(zone exports only)* |
| `id` | Unique rule ID (32-character UUID) |
| `version` | Rule version number (auto-incremented on each change) |
| `ref` | User-defined external reference identifier |
| `description` | Human-readable rule name / description |
| `action` | Action taken on match: `block`, `managed_challenge`, `js_challenge`, `challenge`, `log`, `execute`, etc. |
| `expression` | Firewall Rules Language expression that triggers the rule |
| `enabled` | `True` / `False` — whether the rule is currently active |
| `score_threshold` | OWASP anomaly score threshold (OWASP last rule only) |
| `categories` | Semicolon-separated tags, e.g. `sqli; wordpress; paranoia-level-1` |
| `last_updated` | ISO 8601 timestamp of the last modification |
| `ap_id` | `action_parameters.id` — target managed ruleset ID (execute rules) |
| `ap_ruleset` | `action_parameters.ruleset` — `"current"` or explicit ruleset ref |
| `ap_version` | `action_parameters.version` — `"latest"` or pinned version |
| `ap_uri` | `action_parameters.uri` as JSON (URL rewrite rules) |
| `ap_headers` | `action_parameters.headers` as JSON (header transform rules) |
| `override_action` | Ruleset-level override action (overrides all rules in the set) |
| `override_enabled` | Ruleset-level enable/disable override |
| `override_sensitivity_level` | Sensitivity level override |
| `override_rules_count` | Number of individual rule-level overrides configured |
| `override_rules` | Rule-level overrides as JSON array |
| `override_categories` | Category/tag-level overrides as JSON array (e.g. OWASP paranoia levels) |
| `action_parameters_raw` | Full `action_parameters` object as raw JSON (for auditing) |

---

## How Cloudflare WAF managed rulesets work

Understanding the two layers helps interpret the output:

**Base managed rulesets (account level)**  
The Cloudflare Managed Ruleset and OWASP Core Ruleset are pre-built by Cloudflare and are read-only. They exist at the account level and contain the full catalog of WAF rules. The `cloudflare_managed_ruleset_*` and `cloudflare_owasp_ruleset_*` files represent this catalog.

**Zone entry-point rulesets (zone level)**  
When you deploy a managed ruleset to a zone in the dashboard, Cloudflare creates an `execute` rule in the zone's WAF entry-point ruleset. That rule points to a base managed ruleset by ID and carries any overrides you have configured. The `waf_entrypoint_*` files represent this zone-specific deployment configuration.

The OWASP ruleset uses a score-based system: each matching rule increments a threat score; the final rule in the ruleset executes an action (block, challenge, etc.) when the total score exceeds the configured threshold. Configuration is done via `override_categories` (paranoia level) and `override_rules` (score threshold + action on the last rule).

---

## Notes

- **Ruleset ID discrepancy:** The Cloudflare Managed Ruleset ID used in this script (`efb7b8c949ac4650a09736fc376e9aee`) comes from the official Cloudflare API documentation. Some third-party guides list a different ID (`efb7b8c13c01412088691439376e9aee`). If the script cannot find the managed ruleset, verify the ID against the [official reference](https://developers.cloudflare.com/waf/managed-rules/reference/cloudflare-managed-ruleset/) or update `CLOUDFLARE_MANAGED_RULESET_ID` at the top of the script.
- **Token verification:** The script attempts to verify the token via `/user/tokens/verify` (User API tokens) or `/accounts/{id}/tokens/verify` (Account API tokens). Some tokens lack the `API Tokens: Read` permission and will show a verification warning — they are still usable if they have Firewall Services access.
- **Zones without managed rules:** Zones that have not had a managed ruleset deployed will show a `Warning` in the console output and will be excluded from the zone entry-point export. This is expected.
- **Large accounts:** For accounts with many zones the all-zones export may take a minute or two due to per-zone API calls. Zones are fetched in pages of 50.

---

## References

- [Cloudflare Managed Ruleset reference](https://developers.cloudflare.com/waf/managed-rules/reference/cloudflare-managed-ruleset/)
- [Cloudflare OWASP Core Ruleset reference](https://developers.cloudflare.com/waf/managed-rules/reference/owasp-core-ruleset/)
- [Rulesets API — List and view rulesets](https://developers.cloudflare.com/ruleset-engine/rulesets-api/view/)
- [Rulesets API — JSON object reference](https://developers.cloudflare.com/ruleset-engine/rulesets-api/json-object/)
- [Find your Account ID and Zone ID](https://developers.cloudflare.com/fundamentals/account/find-account-and-zone-ids/)
