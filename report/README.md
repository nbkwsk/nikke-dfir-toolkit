# report/ — NIKKE DFIR Report (RPT-01, initial version)

Turns an **Assess output 0.2** (`assess/Invoke-Assess.ps1`) and, optionally, a **B0 parser report 0.1** into a
Japanese Markdown report for general Windows users.

Status: initial implementation, synthetic tests only. **Not reviewed, not for distribution.**

## What it does / does not do

- Shows the Assess decision as it is: XU / X0 / X1 / X2 / X4, `assessment_reason`, the five phases separately,
  propositions (used vs. direct status, inferred), findings (input vs. used evidence grade), collection / upload /
  exfiltration separately, persistence, coverage gaps, and the Assess recommendations.
- Does **not** re-assess, change the decision, add recommendations or design a new schema.
- HSTS (R03, display only): when the Assess output has HSTS findings (`source_kind` `hsts`), a fixed note follows the
  findings table (3.2): HSTS is a weak trace (E2 / suspected at most) that cannot establish contact time, connection
  success, C2, agent execution or exfiltration; a missing record is not proof of no past contact; a complete but
  indeterminate HSTS finding is not "not detected"; an incomplete one (any coverage other than complete /
  not_applicable) is a coverage gap; partly complete is not fully investigated; `not_applicable` is out of scope and
  never counted as complete. Further fixed texts: phase 1 line with the Assess `exposure` state; `X0` +
  `MSG_X0_PHASE1_CONTACT` explanation (strength left to that line); `XU` / `coverage_insufficient` with a detected
  finding; section 4 note only for `HSTS_ANALYTICS_INSIGHTJS_COM` with `hsts` / `c2_contact` / `detected` and the
  adopted `suspected` / `E2`. Conditions use existing Assess output fields only. HSTS key absence and `noncanonical_only` reach Assess
  as the same finding and are not distinguished; per-variant detail is not shown (not in the Assess output).
- Summary (PM-UX-TEXT-001-R1, display only): an unnumbered `## 結果のまとめ` block follows the title and the short intro,
  before chapter 1. It has four parts - 調査結果 (level label; XU by its official reason: 判定不能（調査不足）/ 判定不能（疑わしい痕跡あり）),
  主な調査所見, 今後の対応 (the Assess recommendations, same set, same order, catalog text) and 調査範囲に関する重要な注意 (coverage,
  not-a-proof for X0 / XU coverage, private notice). Every line is a fixed text selected from validated Assess values; nothing is
  recomputed, Assess notes are not repeated, and the block never depends on the parser report. The chapter numbers and structure, cross references,
  markers and the end marker are unchanged (chapter wording was revised; see the PM-UX-TEXT-001-R1 comparison). Tests: RPT-UX-01..06.
  PM-UX-TEXT-001-R2 (summary only): the result line is 「**調査結果（<code>）：<label>**」 from `SummaryLevelLabel` (X0 by message code,
  XU by reason; chapter 1 keeps the enum label); an XU (coverage) never reads as an examined negative; an uninterpretable input shows
  phase-1 contact as not evaluated; external sending and exfiltration content are one line each from their own Assess state, and
  sending is never shown as exfiltration. Label catalog adds `summary_level_label` (display only; no input JSON change); `summary_text`
  (R1, display only) drops its five `flow_*` keys for `up_*` / `ex_*` / `flow_upload_not_exfil` and `result` now takes two values
  (code, label); added display keys `meaning_uninterp`, `no_basis_xu`, `no_basis_xu_det`, `no_basis_xu_contact`, `contact_uninterp`.
  Tests: RPT-UX-07..12.
- SRUM is not linked: the report says 「専用調査の結果が未提供のため、この項目は判断できません」 (never "not detected").
- K2F residue without the dedicated result (D-03): 「結果が提供されていないため、未評価です。残存がないという意味ではありません。現在も動作しているかどうかは、この調査では評価しません。」
- Sharing (G-03): the report says it is private and never names a file as shareable by its file name.
- Parser supplement (R1, display only): when the parser report carries `k2f_residual`, `chromium_analysis`,
  `transport_security_analysis` or `variant_observation`, the report shows them in 3.4 (Code Cache / LevelDB / HSTS detail /
  launcher variants) and 5.1 (K2F residue at collection time), each split into 「確認された事実」「証拠に基づく推察」
  「確認できないこと」, between the fixed markers `<!-- nikke-dfir-report: parser supplement begin/end -->`. They never
  change the decision, the findings table or the recommendations; DLL load and the current state are always "not
  confirmed"; held E3 candidates are described as not adopted (E2). An absent section keeps the previous output (K2F:
  「…未評価です。残存がないという意味ではありません…」, D-03); a present section is strictly validated (E3 / E4, `e3_enabled`, an evaluated load or current
  state, unknown enum values, raw ids, contradictory K2F groups, more than 2000 rows make it invalid). An invalid section
  is not shown: the report keeps the Assess part and the other sections and states with a fixed text that this
  supplement could not be used (never "not detected") - R1-R03. Required parser fields, the parser schema, the Assess
  output, internal errors and the final safety check still refuse the whole report. Exit / `ok` = the report was
  generated, not that every source was analysed. K2F facts are built from detected findings only; a DLL / remnant
  record whose copy is not verified is shown as "record exists, not confirmed" (R1-R05). Raw tokens and group ids are
  never written (labels and display-side numbering only).
- X3 is never produced; an input that claims X3 is refused (`REPORT_X3_NOT_SUPPORTED`).
- A parser report cannot be bound to the same case. It is shown as unverified supplementary information and never
  changes the decision or the recommendations.

## Files

| File | Role |
|---|---|
| `src/Report.psm1` | Pure module: `Invoke-NikkeReportBuild`, `ConvertTo-NikkeReportMarkdown`, `Get-NikkeReportErrorCatalog`, `Get-NikkeReportInfo`, `Get-NikkeReportLabelCatalog` |
| `src/ReportOutput.psm1` | File output for the CLI: temp file + rename, never overwrites (`Save-NikkeReportFile`) |
| `Invoke-Report.ps1` | CLI: path checks, file reading, loading the Assess catalog / enums and the IOC ledger, output |
| `tests/Test-Report.ps1` | Synthetic tests R01–R15, RPT-G4-D01–D06 / E01–E08, HSTS-R03-*, RPT-P01/P02, CLI tests. **Internal development test, not in the public set** |
| `tests/ReportSamples.ps1` | Synthetic sample definitions shared by the tests and the review-pack generator |
| `tests/New-ReportReviewSamples.ps1` | Writes the review pack (refuses to overwrite) |
| `docs/review/` | Review pack: synthetic Markdown samples (X1 / XU / X0 / X2 / X4, HSTS) and the Japanese label list (`labels_ja.md`); R09f checks it equals the current output. **Internal, not in the public set** (`tests/New-ReportReviewSamples.ps1` can write the same pack to a new folder) |

## Module contract

```powershell
Invoke-NikkeReportBuild -AssessResult <obj> -AssessCatalog (Get-NikkeAssessCatalog) `
    -AssessEnum (Get-NikkeAssessEnum) -Ledger <parsed ioc-ledger.json> [-ParserReport <obj>]
# -> { ok, error_code, error_ja, markdown }   (never throws; markdown is $null when ok is $false)
ConvertTo-NikkeReportMarkdown  # same parameters -> Markdown string, or throws one fixed code
```

- A failure is a result with `ok=$false` and no Markdown (or a terminating fixed code), so an error code can never
  be saved as a report. A successful Markdown always starts with the fixed title and ends with the completion
  marker `<!-- nikke-dfir-report: end of report -->`; a file without it is incomplete.
- No file, registry, network, process, clock or environment access (static test RPT-P01).
- Supported: `nikke-dfir-assess-output/0.2`, engine `0.2.0-input02` or `0.2.1-p2b`, IOC ledger `0.1.0-sprintA`,
  results from Assess input 0.1 and 0.2; parser report `nikke-dfir-b0-parser-report/0.1` (any `0.1.x` builder).
- Engine version (D-G4-ENG): the Assess result and the Assess catalog must carry the **same** supported engine version
  (exact, case-sensitive). Order of checks: the catalog is validated first, so a catalog engine that is not
  supported (missing, wrong type, other spelling) -> `REPORT_CATALOG_INVALID`, whatever the result says (also when
  both sides carry the same unsupported value). With a supported catalog, a result engine that is not supported or
  differs from the catalog -> `REPORT_ENGINE_UNSUPPORTED`. The `0.2.1-p2b` support is tested as a version contract
  only (synthetic, engine_version changed); E2E compatibility with the real P2-b Assess build is not yet verified.
- Allowlist by construction: only closed enum values, ledger codes / check IDs, `SID_ALIAS_nn` / `SRC_nn`,
  validated UTC times, version strings, counts and fixed texts are written. `message_ja` / `text_ja` from the input
  must equal the Assess catalog and are never written; the catalog text is used instead.
- Assess output: unknown properties are refused (strict, version-pinned).
- Parser report 0.1: fields the Report does not use (including unknown future fields) are ignored - never read,
  traversed or written. The used fields (`schema_version`, `parser_version` if present, `collector_version_status`,
  `target_scope_status`, `integrity` {root hash, external comparisons, index syntax / content, negative allowed},
  `sources[]`, `checks[]`) are strictly validated; an invalid value, a missing field or another schema is refused.
- Load: fixed array limits (findings 5000, gaps 2000, engine notes 20000, parser sources 2000 / checks 500), no
  recursion into input data; JSON nesting is limited by the reader (PS 5.1: about 100 levels -> invalid JSON).
- Checks are limited to schema, type, enum, fixed text and consistency between existing decision fields
  (level / reason / `decision_rule` / `message_code`, `coverage_warning` vs. gaps, counts, `input_interpretable`).

## CLI

```
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\report\Invoke-Report.ps1 `
    -AssessResultPath .\assess_result.json [-ParserReportPath .\parser_report.json] [-OutputPath .\report.md]
```

- `-OutputPath`: a new local `.md` file (UTF-8 with BOM). Existing files are never overwritten. The report is fully
  generated and validated before any file is created. It is written to `<name>.<random>.partial` in the same folder,
  flushed, then renamed to the final name (the rename fails instead of overwriting). On failure only that temporary
  file is deleted. A crash can leave a `.partial` file; it is never a `.md` file.
- Without `-OutputPath`: UTF-8 bytes on stdout (console code page unchanged; use `-OutputPath` to read Japanese).
- Paths: local only (no UNC / device path / network drive / reparse point), checked before anything is opened.
  Input files over 16 MB are refused.

| Exit | stderr | Meaning |
|---|---|---|
| 0 | – | report written |
| 2 | `REPORT_CLI_PATH_REFUSED` | path not allowed, output not `.md`, or output folder missing |
| 3 | `REPORT_CLI_INPUT_UNREADABLE` / `REPORT_CLI_INPUT_TOO_LARGE` / `REPORT_CLI_INPUT_JSON_INVALID` | input problem |
| 4 | `REPORT_CLI_DEPENDENCY_INVALID` | Assess module or IOC ledger missing / invalid |
| 5 | `REPORT_CLI_INTERNAL_ERROR` / `REPORT_CLI_POWERSHELL_UNSUPPORTED` | unexpected failure / PowerShell 6.0–7.4 |
| 6 | `REPORT_INPUT_REJECTED <code>` | the Report refused the input (code below) |
| 7 | `REPORT_CLI_OUTPUT_EXISTS` / `REPORT_CLI_OUTPUT_WRITE_FAILED` | output exists (not overwritten) / cannot be created |

## Report error codes

| Code | 意味 |
|---|---|
| `REPORT_INPUT_NOT_OBJECT` | Assessの結果がJSONオブジェクトではない |
| `REPORT_SCHEMA_UNSUPPORTED` | 対応していないAssess出力スキーマ |
| `REPORT_ENGINE_UNSUPPORTED` | 対応していないAssessエンジンのバージョン（Assessの固定文一覧と版が異なる場合を含む） |
| `REPORT_LEDGER_UNSUPPORTED` | 対応していない、またはAssessの結果と一致しないIOC台帳のバージョン |
| `REPORT_FIELD_MISSING` / `REPORT_FIELD_UNKNOWN` / `REPORT_FIELD_INVALID` | 必須項目なし / 未知の項目 / 型・値が不正 |
| `REPORT_TEXT_MISMATCH` | 表示文が固定の文と一致しない |
| `REPORT_DECISION_INCONSISTENT` | 判定項目どうしが矛盾 |
| `REPORT_X3_NOT_SUPPORTED` | X3を含む結果（現行Assessは出力しない） |
| `REPORT_INPUT_TOO_LARGE` | 入力が大きすぎる |
| `REPORT_CATALOG_INVALID` | Assessの固定文一覧・列挙値がReportの対応範囲と不一致 |
| `REPORT_LEDGER_INVALID` | IOC台帳の形式が不正 |
| `REPORT_PARSER_REPORT_UNSUPPORTED` / `REPORT_PARSER_REPORT_INVALID` | Parserレポートのスキーマ非対応 / 形式不正 |
| `REPORT_INTERNAL_ERROR` | 内部エラー（詳細は出力しない） |

## Test

`tests/Test-Report.ps1` is an internal development test and is not in the public set. In the public tree the Report module is
exercised by `core/tests/Test-CoreE2E.ps1` and `parser/tests/Test-B0Parser.ps1` (Windows PowerShell 5.1 x64, standard user,
`-ExecutionPolicy RemoteSigned`).
