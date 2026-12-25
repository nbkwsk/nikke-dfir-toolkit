# assess/config

| File | Purpose |
|---|---|
| `schema.json` | Closed enums from design v1.3.1 §0.3 (verbatim, no synonyms) plus the Assess input/output contract. `Test-Assess.ps1` (ENG-S01; an internal development test, not in the public set) fails if this file and the engine diverge. |
| `ioc-ledger.json` | Fixed `finding_code` → `check_id`, proposition, maximum grade/status, attack-specificity, protective tier, source kinds, provenance. Not a complete IOC list; contains no values taken from any user's PC. |

## Minimal input

```json
{
  "schema_version": "nikke-dfir-assess-input/0.1",
  "findings": [
    { "check_id": "P2-03", "finding_code": "K2F_AGENT_STATE_KEY_VALID", "proposition": "agent_stage_reached",
      "finding_status": "detected", "coverage_status": "complete", "evidence_grade": "E3",
      "proposition_status": "probable", "source_kind": "leveldb", "source_id": "SID_ALIAS_01" }
  ],
  "scope": {
    "target_scope_status": "resolved",
    "period_start_basis": "verified_install",
    "verified_first_use_utc": "2026-10-15T03:00:00Z",
    "primary_log": { "coverage_status": "complete", "coverage_reason": "none", "coverage_window": "covered", "covered_from_utc": "2026-10-15T03:00:00Z" },
    "independent_supplement": null,
    "core_sources": {
      "code_cache": { "coverage_status": "complete", "coverage_reason": "none" },
      "local_storage": { "coverage_status": "complete", "coverage_reason": "none" },
      "transport_security": { "coverage_status": "complete", "coverage_reason": "none" },
      "temp": { "coverage_status": "complete", "coverage_reason": "none" },
      "hkcu_com": { "coverage_status": "complete", "coverage_reason": "none" },
      "known_dll_path": { "coverage_status": "complete", "coverage_reason": "none" }
    },
    "deletion_attribution": ["unknown"]
  }
}
```

Rules enforced by the engine:

- `schema_version` must be exactly `nikke-dfir-assess-input/0.1` and `findings` must be an array. `findings: []` means "searched, nothing found". A missing/null/non-array `findings`, or a missing/null/other `schema_version`, makes the whole input uninterpretable: no finding is evaluated and the result is XU/`coverage_insufficient` (`input_interpretable=false`). A missing or non-object `scope` blocks X0.
- A `verified_install` / `verified_first_launch` basis requires a valid `verified_first_use_utc` (ISO-8601 UTC with `Z`). If it is missing/null/malformed the start is NOT guessed (tamper time is kept) and the fatal gap `PERIOD_START_TIME_UNVERIFIED` blocks X0 (errata §7, A-03).
- `coverage_status=partial` is non-fatal only for reasons in the allowlist `definitions.non_fatal_partial_reason` (currently `compressed_unparsed`; for a finding also `finding_status` detected/not_detected and `source_kind` leveldb/http_cache; for the core scope only `local_storage`, A-05). Any other partial (e.g. `parser_error`, `limit_reached`, or `indeterminate`) blocks X0; positives are kept with `coverage_warning=true` (errata §7, A-04).
- X3 is fail-closed in this version: `check_id` / `implied_by` matches are never treated as collection↔upload correlation (errata E-04).

- Required finding fields: `check_id`, `finding_code`, `proposition`, `finding_status`, `coverage_status`, `proposition_status`, `source_kind`. Optional fields default to their weakest value (`coverage_reason=none`, `coverage_window=unknown`, details `unknown`, `implied_by=[]`, `time_basis=unavailable`, `observed_time_utc=null`).
- `finding_code` must exist in the ledger and its `check_id`/`proposition`/`source_kind`/details must match the entry; otherwise the finding is rejected (its values are never copied).
- `detected` ⇒ grade E1–E4 and status `suspected|probable|observed`; `not_detected` ⇒ grade `null` and `none_observed|unknown`; `indeterminate` ⇒ grade `null` and `unknown`. `partial` requires a `coverage_reason` other than `none`.
- `source_id` is an alias (`SID_ALIAS_nn` / `SRC_nn`) or `null`. Times are ISO-8601 UTC with `Z`.
- Unknown extra properties are ignored. Any rejection prevents X0.
- Field names are matched case-sensitively: `Findings`, `FINDING_CODE`, `Target_Scope_Status` are treated as absent (adversarial review ADV-01).
- Read JSON with `ConvertFrom-NikkeAssessJson` (`src/AssessJson.psm1`), not the default `ConvertFrom-Json`: it keeps date-like strings as strings, so `\/Date(ms)\/` or other non-canonical forms are rejected on PS 5.1 and 7 alike (ADV-09). PowerShell 6.0-7.4 is refused (no `-DateKind`).

## Ledger rules (validated by `Test-NikkeAssessLedger`)

- `max_status` may not exceed what `max_grade` allows (E1/E2→suspected, E3→probable, E4→observed).
- `attack_specific=false` ⇒ `protective_tier=none`, and (except `cleanup`) `max_grade=E1`.
- `baseline_non_ioc` entries are never attack-specific and are excluded from aggregation.
- `validation_status`: `reported` = taken from design v1.3.1 / researcher reports, `unverified` = parser/format or sample not yet confirmed. Nothing is `verified` by this implementation.
