# Changelog

> Public source tree note: this is the development history of the collector. Some test, build, review and design/plan files named in this history are internal development files and are not part of the public source tree; The stand-alone collector starter (v0.2.1-rc2: `Start-NikkeB0.ps1`, its `.cmd`, README and `SHA256SUMS.txt`) and its starter test are not part of the public source tree; the collector of this tree (v0.2.1-rc3) is used only through the RC1 kit, which is built only with `tools/New-PreviewKit.ps1` (see `BUILD_FROM_SOURCE.md`).

## v0.2.1-rc3 — PM-RC1-QUALITY-FINAL-001 (formally fixed 2026-12-17, DEV-RC1-QF1-FIXATION-001)
- **Distribution:** v0.2.1-rc3 is used only through the NIKKE DFIR Toolkit v1.0 RC1 kit. The stand-alone starter (`Start-NikkeB0.ps1`, its `.cmd`, README and `SHA256SUMS.txt`, v0.2.1-rc2) was not updated and is not part of the RC1 distribution.
- **Long destination paths:** the temporary copy is now made directly in `evidence_files` as `.partial-<32 hex>`. The longest possible path is destination + 173 characters. A destination above 86 characters is refused before anything is collected. A copy that still does not fit gets its own issue code `copy_path_too_long` (it is no longer reported as an access failure). No Windows long-path setting is read or changed.
- **Closing check:** the SHA-256 read from every stored copy when the case index is made is compared with the SHA-256 of the copy at its acquisition; after that, the presence and the length of every copy are looked at once more. A lost or changed copy gives `copy_lost_or_changed`, and the coverage of that artifact becomes partial. The content is not read a second time: a change of the same length after the index was made is not seen here (the Parser hashes the copies again at the analysis). Acquisition and check are not one atomic step, and later changes are not prevented. Event logs and the private lists are not part of this check.
- **Temp folders:** the profile's `Local\Temp`, the user's TEMP / TMP settings and the process TEMP / TMP are scanned (each folder once). The path is checked from the drive root down before anything in it is listed; links, drive roots, network paths and folders outside the profile that do not belong to the signed-in user are not searched. A folder that is left out or cannot be read gives `temp_location_not_scanned` or `temp_directory_failed`, and the search is never shown as complete. `temp_folders_scanned` counts only folders that were listed to the end.
- **New SUMMARY keys (counters, booleans, fixed words):** `path_too_long_files`, `close_check`, `copies_lost_or_changed`, `copies_not_checked`, `chrome_persistence_files_lost_or_changed`, `temp_folders_scanned`, `temp_folder_not_scanned`.
- Tests: synthetic checks outside the repository (PASS=30 FAIL=0). `tests/Test-B0Collector.ps1` was updated **statically only** (summary key list, temporary-copy name) and was not run.

## E-RC1 candidate for v0.1-RC1: collector P-2 + guide P-1 (uncommitted candidate; not built, not published)
The collector version string stays `0.2.1-rc2` (owner decision); the file is identified by its new SHA-256 `a673edac759576f3692d81e2bd73494edf4b2aba95d1403753f70f6d1afd9299`, the commit and the integrated product version v0.1-RC1. The L4 kit name is unchanged.
- Collector (P-2): a normal start (no `-IncludeOtherProfiles` / `-IncludeSecurityLog`) that is elevated, SYSTEM / a service, or whose token cannot be checked stops before anything is collected (exit 1). The existing explicit privileged contract is unchanged. No new option.
- Guide (P-1): result wording no longer says "no problem found"; FAILED says records may or may not be saved; a NOT_STARTED cause for "Run as administrator" was added. Collector pin updated in the guide, the builder, the verifier and the tests.
- Tests: A02 split into A02-E (elevated normal start refused; admin-only) and A02-C (synthetic space shortage, standard user, test-only collector copy). The VHDX run was removed.
- Verified: standard-user harness on the development PC only. Not done: admin tests, a full run from an L4 ZIP, T1 with the P-2 collector.

## Launcher L4 for v0.2.1-rc2 — distribution candidate (G8-B1..B5, 2026-11-21; not built, not published)
The collector is unchanged: v0.2.1-rc2, SHA-256 `8b29d797709c1934144f7fa8c408f91691ec303f19d485e7c9d110dba9867083`. The L1/L2/L3 ZIP hash files are kept and pinned.
- Start path (G8-B1): the `.cmd` starts the guide, and the guide starts the collector window, with `-ExecutionPolicy RemoteSigned` instead of Bypass. An unsigned script with Mark of the Web is refused, and nothing works around it.
- L4 label (G8-B5):
  - The guide's `$script:LauncherVersion` (shown on screen and written to `_verification.txt`), the guide header and the `.cmd` comment now say L4.
  - Screens and checks are unchanged from L3. The `.cmd` differs from G8-B1 only in its line-2 comment.
- README: marked as an unpublished candidate, not the final public README.
  - The publication URL, name and announcement channel are left undecided.
  - New steps: hash check (preferably on another clean PC), and the limits of a hash match.
  - New: an explanation of the MOTW stop and a conditional manual unblock of the ZIP only, after the user has confirmed the source and the SHA-256. The tool never removes MOTW itself.
  - Troubleshooting covers the MOTW case.
- `dist/Build-B0Kit.ps1`: builds the candidate `NIKKE-B0-Collector_v0.2.1-rc2_L4`.
  - It needs an approval switch.
  - It refuses if the output or a leftover `.partial` file exists. It writes `.partial` files with CreateNew and renames them, and never deletes or overwrites anything.
  - The earlier artefacts are pinned and re-checked. The other files in `dist/` are compared before and after.
- New `dist/Test-B0Kit.ps1`: a read-only verifier of a built ZIP. It checks the entries, the internal SHA256SUMS, `.zip.sha256`, the collector pin, the sources, the timestamps and the earlier artefacts.
- New `dist/Update-RepoSha256Sums.ps1`: a deterministic generator of the repository record `collector/SHA256SUMS.txt`.
  - It uses a fixed list in a fixed order. The record itself and the `.zip.sha256` files are not listed.
  - It runs in check mode by default.
- Tests:
  - New `tests/Test-B0KitPure.ps1` (static and pure; ZIPs built in memory only).
  - `Test-B0ExecPolicy.ps1` B06c now expects the conditional manual unblock text instead of "no unblock procedure".
  - The `Test-B0MotwCmd-Synthetic.ps1` `.cmd` pin follows the L4 `.cmd`.
- Not done: building the ZIP, running the collector through L4 (RemoteSigned collector window), the finished-ZIP pass-through, publication.

## Launcher L3 for v0.2.1-rc2 — T1 result and general-user usability (2026-11-08)
The collector is unchanged: v0.2.1-rc2, SHA-256 `8b29d797709c1934144f7fa8c408f91691ec303f19d485e7c9d110dba9867083`. The rc1/rc2 tags, the L1/L2 ZIP hash files and the T1 evidence on the USB drive are kept.
- **T1 (official ZIP `NIKKE-B0-Collector_v0.2.1-rc2_L2.zip`, dev PC Windows 10 22H2, standard user, NTFS USB D:): passed.**
  - The owner ran the ZIP from the GUI, adding a harmless mock Launcher with the folder dialog.
  - The read-only verification script gave PASS=15 FAIL=0.
  - Checked: exactly one case; version and tool hash; not elevated; `collection_aborted=false`; `case_index_status=complete`.
  - Checked: the index hash equals SUMMARY, every one of the 23 entries matches, and every case file is indexed.
  - Checked: 4 manifest copies are inside `evidence_files` and in the index; `issues_count`=0; no `.partial-*`.
  - Checked: debug.log and 2 tinyget files were copied with the baseline hashes, and the mock sources are unchanged.
  - Checked: event logs ran with default settings (5 saved, DNS-Client disabled); only `NIKKE_IR` was added on D:.
  - Duration (SUMMARY): 5.65 s.
  - Not captured: the screen text and the `.cmd` exit code, because the window was already closed. The expected classification computed from the SUMMARY is "completed". The owner reported that the screen matched.
  - A `.zip` of the case was created next to it 390 s after the run ended. The tools contain no ZIP code, so it is not tool output.
- L3 destination (guide only; the collector's existing `-AllowSystemVolumeDestination` is used):
  - Removable drives are listed first as recommended. The Windows drive is now selectable as `C:\NIKKE_IR`, which a standard user can create.
  - New `F` option: choose any local folder in a dialog. A volume root becomes `<root>\NIKKE_IR`. The guide refuses, with plain reasons: UNC/network or unknown drives, user profile, AppData, Temp, Windows, Program Files, inside or containing a Launcher, NIKKE-named folders, cloud-sync folders (OneDrive env vars and common client folder names), reparse points, non-NTFS/ReFS, and less than 512 MB free. The collector checks again and stays authoritative.
  - Fixed drives (incl. C:) get a short warning about overwriting deleted-file traces and an extra Y. The Launcher's drive gets a stronger warning.
  - `-AllowSystemVolumeDestination` is passed only when the confirmed destination is on the Windows drive. No elevation.
- L3 result screen in plain Japanese: run state and save state stay separate; debug.log/tinyget are shown; problems are in plain words (coverage keys and event log names mapped to categories); the location is shown; and the screen states this is not an infection check.
  - Removed from the screen: `risk_status`, internal codes, exit codes and hash values. All remain in SUMMARY and the private files.
  - The file count is now "NIKKE・Chrome 関連でコピーしたファイル", with event logs and PC-state lists mentioned separately.
- Hashes: no manual recording any more. The guide writes `<case>_verification.txt` NEXT TO the case folder, never inside it. It holds `case_index_sha256`, `summary_sha256`, the collector hash, the result and `recorded_utc`, and is never overwritten. Because it is outside the case, the case index, manifest and SUMMARY are unchanged and nothing hashes itself. It is documented that it is not independent proof, because it is on the same drive.
- Intro text: "集めた調査記録を、指定した場所に保存します". It says the tool has no function that automatically sends records to the internet; there is no absolute "no traffic" claim.
- Tests (dev PC, standard user, harmless fixtures, Chrome closed). The guide is used unchanged except two marked patches (E7 junction mapping, E6 long copy):
  - Unit U01–U13 (new: U03d, U05d, U11/U11b/U11c folder rules, U12a–d screens, U13 verification record).
  - E3: C: folder via F, warnings with N then Y, completed, verification record and index consistent.
  - E9: partial screen. E6: failed screen. E7: not started. E11: USB route listed first, no warning, consent N writes nothing. E12: C:\NIKKE_IR offered, warning, nothing created. E13: Documents, junction and Dropbox refused.
  - Counts are in the PR.
- Remaining: a pass-through check with the finished L3 ZIP (destination choice and result screen) has not been done yet.

## v0.2.1-rc2 + launcher L2 — release blockers B1–B3, I1, I3 (2026-11-08)
rc1 is kept unchanged as tag `b0-collector-v0.2.1-rc1` (SHA-256 `5231262982daecdcb0efa2641da359317260522317e4a597fc42b9d8ae48f5a3`); its committed ZIP hash file is unchanged. Collector rc2 SHA-256: `8b29d797709c1934144f7fa8c408f91691ec303f19d485e7c9d110dba9867083`.
- B1 (found by static review; no real network traffic was observed or tested). Before rc2, volume queries ran before the drive type check, so a mapped network drive could be queried.
  - Collector: new `Test-LocalReadyDrive` checks DriveType first (GetDriveType, no remote I/O). Only Fixed/Removable drives are then asked `IsReady`. Used in fixed-location Launcher discovery and in Capture-Advanced.
  - Check-Destination now checks the drive type before the reparse walk and `IsReady`.
  - Guide: `Get-DestinationChoices` queries `IsReady`, format, free space and label only for a non-system Fixed/Removable drive.
- I3 network-located sources: new `Test-LocalPathString`, which uses the path string and the drive type only; the path itself is never accessed.
  - The collector refuses before any access when `APPDATA`, `LOCALAPPDATA` or `TEMP` is on a network or unknown location (exit 1, no case).
  - It skips an opt-in other-user profile on such a location, a `-LauncherDir` on such a location (issue `launcher_path_not_local`), and such an `-ExistingSrumCopy`.
  - The guide stops with a Japanese message (exit 12).
  - Not detectable: network storage presented as a local disk (iSCSI, a VHD mounted from a share), and traffic made by PowerShell or Windows itself.
- B2: the guide shows two lines, "collection run state" and "evidence state". Rules:
  - Newly counted as partial: `budget_reached`, `skipped_files>0`, and coverage values `partial_*`, `unsafe_*`, `unavailable`, `captured_truncated`, `requires_admin`.
  - Also partial: debug.log copied from fewer Launchers than were found, and any event log in `private\event_log_coverage.json` other than `saved` or `disabled` (including a missing file).
  - Not counted: `missing` (variant not installed) and `not_collected_*` (by design).
  - Reasons are listed in Japanese. Hashes are explained as change detection, not completeness.
- B3: Launcher discovery runs before destination selection.
  - Every found Launcher is shown with debug.log presence and last-write time, read-only.
  - "Add another Launcher folder" is offered even when discovery found some. With no debug.log anywhere, an explicit warning asks the user to add the real folder.
  - Added folders, validated as before and de-duplicated, are passed as one `string[]`: `-LauncherDir 'a','b'`. The total stays at most 16.
- I1: removable drives are labelled as recommended. A fixed drive needs an extra Y after a USN / free-space warning; a drive holding a found or added Launcher gets a strong warning. Fixed drives are not forbidden.
- Versions: collector `0.2.1-rc2`, launcher L2. The guide's embedded collector hash, `.cmd` comment, README, `dist/Build-B0Kit.ps1` (now `NIKKE-B0-Collector_v0.2.1-rc2_L2.zip`) and SHA256SUMS are updated.
- Tests (dev PC, standard user, PS 5.1, harmless fixtures): see the PR for the counts.
  - Unit tests U01e/U07: mocked drives record every property access. U08 checks path strings. U09 checks static order. U10 is a limited Capture-Advanced run on real local drives.
  - U04/U04b/U04c: 26 + 7 result classes and the reasons. U03: 3 Launcher paths with quotes and commas arrive as 3 elements.
  - C01: the collector refuses network `APPDATA`/`TEMP` and an unknown-drive `LOCALAPPDATA` using a loopback UNC path and an unused letter.
  - Flows: E3 (auto + I1 warnings + two-part status), E9 (old empty Launcher plus custom Launcher), E10 (guide I3 stop), E6/E7 (RC1-VM-01 regression), plus the collector harness.

## Launcher L1 — review fixes (2026-11-08)
- The guide and the `.cmd` now pass on a meaningful exit code. Before, the guide always ended with `exit 0`.
  - 0: collection ran to the end (completed or partial), or the user cancelled before collection.
  - 10: interrupted or failed.
  - 11: stopped before collection.
  - 12: environment check stopped the run (32-bit / not 5.1 / restricted language mode / collector missing or hash mismatch).
  - 13: unexpected guide error.
  - The `.cmd` returns codes of 10 and above unchanged, without its English message; 1 and 2 still mean the guide did not start.
  - The collector launch (`-NoProfile -NonInteractive -Command`) is unchanged.
- README: the unsigned-file warning "may be shown". Run only after the hash matches the distribution page; otherwise stop.
- Regression (dev PC, harmless fixtures): unit U01–U06, E3 normal (`.cmd` 0), E6 Ctrl+C in the collector window (`.cmd` 10), E7 refused before collection (`.cmd` 11): **PASS=38 FAIL=0 SKIP=0**.
- Known limitation: Ctrl+C in the guide window itself stops only the guide (collection continues). The `.cmd` exit code is then not meaningful.

## Launcher L1 for v0.2.1-rc1 — general-user starter (2026-11-08)
The collector is unchanged (SHA-256 `5231262982daecdcb0efa2641da359317260522317e4a597fc42b9d8ae48f5a3`, tag `b0-collector-v0.2.1-rc1`).
- New `NIKKE調査ツールを起動.cmd`: ASCII-only, CRLF. Starts `Start-NikkeB0.ps1` with `-NoProfile -ExecutionPolicy Bypass -File`, and stops with a message when the scripts are missing (ZIP not extracted) or the guide fails (for example blocked by policy).
- New `Start-NikkeB0.ps1` (guide, Japanese). It does not collect anything itself.
  - Stops on: 32-bit / non-5.1 PowerShell, a restricted language mode (AppLocker/WDAC/CLM), or a collector whose SHA-256 is not rc1.
  - Explains the process-only execution-policy Bypass on screen.
  - Lists NIKKE/Chrome processes and asks the user to close them; nothing is stopped.
  - Destination: numbered list of drives. Selectable only if non-system, Fixed/Removable, ready, NTFS/ReFS, and at least 512 MB free; below 8 GB needs a Y confirmation. Every other drive is shown with its reason. With no usable drive it stops (R = scan again). The destination is `<drive>\NIKKE_IR`. `-AllowSystemVolumeDestination` is never passed.
  - Launcher: runs the collector's own discovery functions (fixed locations + Uninstall registry, read-only, loaded unchanged from the hash-checked collector). Only if nothing is found does it offer a folder dialog (Launcher or its parent; must contain `intl_service` or `log\tinyget`; UNC, network drives and reparse points refused) or "continue without Launcher".
  - Consent screen (Y only), then starts the collector in its own console: `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "& '<collector>' -DestinationRoot '<dest>' [-LauncherDir '<dir>'] -IUnderstandSensitiveData"`. Literals use `CodeGeneration.EscapeSingleQuotedStringContent` (also doubles U+2018..U+201B). There is no `; exit $LASTEXITCODE` and no `[Environment]::Exit`.
  - Result: exit code and the SUMMARY of the single new case folder, worst wins. Classes: completed / finished-with-missing-items / interrupted-or-failed / not started. debug.log and tinyget are shown separately. `risk_status` and the issue count are always shown. Both hashes are re-shown (SUMMARY hash computed read-only). Nothing is written into the case.
  - Ctrl+C in the guide window does not stop the collector; the guide says so and where to look.
- `README_FIRST_JA.md`: new general-user section covering steps, destinations, discovery spec, result meaning, execution policy, distribution source and hash check, and troubleshooting. Old `-File` example replaced by `-Command` (RC1-VM-01). The Windows-native Google launcher (`nikke_launcher_google`) is in scope; Android app data inside an emulator is out of scope.
- New `dist/Build-B0Kit.ps1`: builds `dist/NIKKE-B0-Collector_v0.2.1-rc1_L1.zip` (gitignored) with fixed timestamps, plus a committed `.zip.sha256`.
- New tests `tests/Test-B0Launcher.ps1` and `tests/B0ConsoleDriver.ps1`. Dev PC, Windows 10 22H2, PS 5.1, standard user, harmless fixtures, Chrome closed: **PASS=63 FAIL=0 SKIP=0**.
  - Unit tests U01–U06: destination rules, Launcher folder checks, argument round trip through a real `powershell.exe -Command` (quotes incl. typographic, `&%!^$`;()`, Japanese, no code executed), 16 result classes, static rules, collector hash = rc1 = tag blob.
  - E1: double-click path (shell default verb) from a Japanese/special-character folder; the MotW security warning appears; no usable destination stops the run.
  - E2 consent refused. E3 auto-discovery to completed. E4 wrong folder refused, then parent accepted. E5 no Launcher gives "partial" with debug.log/tinyget not collected. E6 Ctrl+C in the collector window gives exit 1, `collection_aborted=true`, shown as interrupted. E7 refused before collection gives exit 1, no case, Japanese next steps. E8 Ctrl+C in the guide window leaves the collector running to a normal finish (exit 0).
  - E2–E8 run a test copy of the guide with 3 marked patches (C: listed, test destination, `-AllowSystemVolumeDestination -SkipEventLogExport`), because the dev PC has no non-system NTFS drive.
  - Not tested: Windows 11, a real non-system NTFS drive, pressing "Run" on the MotW warning (left to the user).

## v0.2.1-rc1 — release candidate for VM testing (2026-11-08)
Frozen for VM testing: from here on, the collector changes only for a new serious defect. Not approved for distribution (general distribution: NO-GO).
- P-B1 follow-up 1: `case_index_status` = partial or failed now sets `risk_status=PARTIAL_OR_REVIEW_REQUIRED`. `collection_aborted` is unchanged.
  - IX09 runs a fault-injected copy with no other issue; its control run is BEST_EFFORT.
  - Before: a failed index write still reported BEST_EFFORT. After: PASS.
- P-B1 follow-up 2: a hash failure on the frozen `collection_issues.json` now fails the whole index (files removed, sha null). Before, it gave `partial` with no issue, which broke I4.
  - IX10: before, `status=partial` and the index file remained. After: PASS.
- Version strings set to `0.2.1-rc1` (`collector_version`, header, console banner).
- Dev PC, standard user: full harness **PASS=83 FAIL=0 SKIP=5 WARN=0**. Static check: 0 problems. Static checker self-tests: 13/13.
- VM test scope: A01/A02, F06 elevated, P-B1 under a full destination, P-B2 registry discovery, P-B7 runtime facts, M01, M02 (see `tests/ADMIN_TESTS_HYPERV_JA.md`). Not started; waiting for owner approval.

## v0.2.1-review — stage 2 (2026-11-08)
- Stage 1 extra checks:
  - U03 (P-B6 escape guard): four destinations with `..` or absolute paths were passed directly. All four were refused as `copy_failed`; nothing was written outside the case and an existing outside file was unchanged. PASS on the stage-1 code, so no change was needed.
  - U04 and F26 found that P-B5 overstated "truncation confirmed" (it reported incompleteness that did not exist):
    - a candidate that does not exist was counted as `budget_skip` (U04 before: `skip_missing=1`);
    - a tree whose only remaining entry was an empty folder set `budget_truncation_confirmed=true` (F26 before: `files=100, confirmed=True`).
  - Fix: `budget_skip` now counts only existing, not yet copied files. `Store-Tree` confirms truncation only when a regular file remains in the folder being enumerated (bounded look-ahead of 1000 entries; nothing is copied). Pending sub-folders alone count as limit reached, not confirmed. After the fix U04 and F26 PASS, and F25 and U02 still PASS.
- P-B2 (launcher discovery from the Uninstall registry):
  - Reads HKLM and HKCU in both 64- and 32-bit views, plus other users' already-loaded hives with admin and `-IncludeOtherProfiles`. Read-only, at most 2000 subkeys per view.
  - An entry counts when its DisplayName or Publisher matches `NIKKE|Level Infinite|Proxima Beta|SHIFT UP`. Its location is `InstallLocation`, or the folder cut out of `UninstallString` / `DisplayIcon` as a string; nothing is executed or resolved.
  - A location is rejected before any file system access when it is UNC, unexpanded (only `%SystemDrive%`, `%ProgramFiles%` and `%ProgramFiles(x86)%` are expanded, from Windows APIs), non-local or non-fixed. A reparse point on the path is also rejected.
  - A location is accepted only if `Launcher\intl_service` or `Launcher\log\tinyget` exists. The fixed paths and `-LauncherDir` are unchanged; duplicates are merged.
  - Outputs: `private\launcher_discovery.json`; summary counters `launcher_registry_entries_matched`, `launcher_registry_candidates_accepted`, `launcher_registry_candidates_rejected`; coverage `launcher_discovery_registry`; issues `launcher_registry_location_unusable` (with a console warning), `uninstall_scan_truncated`, `uninstall_entry_unreadable`.
  - Deviation from the spec: a duplicate is recorded as `duplicate_of_existing_root` (counted as accepted, since that location is collected) instead of `rejected_duplicate`.
  - Tests: U05 (mocked reader; s1 global + Google + `-LauncherDir` duplicate + unrelated entry, s2 no layout, s3 UNC / unexpanded / junction, s4 derived from UninstallString, s5 truncated) and F01k (real registry, read-only). Before: all FAIL (e.g. s1 found only the `-LauncherDir` root). After: PASS. F07 still PASS (no NIKKE entry on the dev PC).
- P-B7 (runtime facts, private only):
  - New `private\collector_runtime.json` holds the collector PID and process start time (UTC) and each phase's name, start, end and status. For every wevtutil child it holds PID, start, exit and exit code, plus the log name; arguments are not stored because they contain the case path.
  - A value that cannot be read stays null and is listed under `missing`. An interrupted phase keeps `end_utc=null`, `status=not_completed`.
  - It is not referenced from SUMMARY. The collector does not decide whether an event is its own.
  - Tests: F01l (PID, phase list and order, start<=end, no paths or identities), E01e (5/5 exports have PID, start and exit), F24b (stopped run: `bulk` phase `not_completed`). Before: all FAIL (`file missing`). After: PASS.
- P-B1 (case index and root hash), finalization order F1–F7:
  - F2: manifest and runtime are written.
  - F3: every case file except SUMMARY, the index and `collection_issues.json` is hashed in memory. Problems become issues: `case_index_unreadable`, `case_index_changed` (size or mtime changed while hashing), `case_index_partial` (new `-MaxIndexSeconds`, default 600), or `case_index_failed`.
  - F4: issues are written and frozen; `Add-Issue` is a no-op after this point.
  - F5: the issues file is hashed and added, then `private\case_index_sha256.txt` is written via `.tmp` + Move. On failure both files are removed and the status is `failed`.
  - F6: SUMMARY is written via `.tmp` + Move and gets `case_index_status` (`complete` / `partial` / `failed`), `case_index_sha256` (null when failed) and `case_index_files`.
  - F7: `ROOT HASH ... case_index_sha256=… summary_sha256=…` is printed, with a request to record both values outside the case. `-RootHashFile` was not implemented.
  - Index format: `# NIKKE-B0 case index v1`, then lines `<sha256 lower>  <relative/path>` (or `UNREADABLE  <path>`), sorted by the UTF-8 bytes of the path, LF line ends, no BOM, relative paths only.
  - Found during implementation (before any commit): in Windows PowerShell 5.1, `[Array]::Sort(keys, items, comparer)` left `items` unsorted. IX01 caught it (`sorted=False`); it now uses `List.Sort` with an explicit Comparison.
  - Tests:
    - IX01: header, format, order, I1 / I2 / I5, issues file listed, status `complete`, root hash = SHA-256 of the index.
    - IX02–IX04: tamper detection on a copy of the case, and the limit that index and SUMMARY can be replaced together.
    - IX05: console hashes match the files.
    - IX07: a locked file gives `partial` + UNREADABLE; the time limit gives `partial`.
    - IX08: injected builder failure → `failed`, sha null, no index or `.tmp`, I1 holds, SUMMARY written.
    - Before: all FAIL (keys missing, function absent, anchor absent). After: PASS.
- Stage 2 verification (dev PC, standard user):
  - Static check: 0 problems. Static checker self-tests: 13/13.
  - Full harness: **PASS=81 FAIL=0 SKIP=5 WARN=0**. No leftover test root.
  - Test fixes:
    - U01 and U02 used their own templates without the new `$script:` initializers, so they broke under StrictMode once P-B1 was added. Their state was fixed; this was a test-side problem.
    - New U06 (unit test of the `Store-Tree` look-ahead, both directions). It was added because mutant mutS1b survived F26: F26 stops at queue level and never reaches the look-ahead.
  - Mutants on the stage-2 code (test-only copies, not committed), each detected:
    - mutS1a (count missing candidates) → U04 FAIL
    - mutS1b (look-ahead always confirms) → U06-neg FAIL
    - mutS1c (look-ahead never confirms) → U06-pos FAIL
    - mutB2a (no layout check) → U05-s2 FAIL
    - mutB2b (no reparse check) → U05-s3 FAIL
    - mutB2c (no UninstallString fallback) → U05-s4 FAIL
    - mutB7a (phase end not recorded) → F01l FAIL
    - mutB7b (wevtutil PID not recorded) → E01e FAIL
    - mutB1a (issues file not indexed) → IX01 FAIL
    - mutB1b (status always complete) → IX07 FAIL
    - mutB1c (index not sorted) → IX01 FAIL
  - Not mutated:
    - The UNC rejection: removing it would make the test itself contact `\\localhost`.
    - The issue freeze after F4: no current failure path adds an issue after F4, so a mutant would not be observable.

## v0.2.1-review — stage 1: P-B5, P-B4, P-B6 (2026-11-08)
For each item, the regression test was added first and FAILED against the unchanged collector, then PASSED after the change.
- P-B5 / B0-F14 (budget skip and snapshot truncation):
  - Once the budget is used up, `Store-File` records `budget_skip` (it used to return silently).
  - The summary gets `budget_skipped_files` and `budget_truncation_confirmed` (true only when something was really left uncopied; `budget_reached` still means the limit was hit).
  - DNS, process, TCP, UDP, service and task snapshots ask for limit+1 rows. More than the limit → `captured_truncated` plus a `<key>_truncated` issue; the limit or fewer → `captured`.
  - Tests: F25 (before: `hsts_budget_skip=0`, keys missing; after: PASS) and U02 (mocked sources; before: `over` FAIL with `captured` and no issue; after: PASS).
  - ProfileList (256 limit) is unchanged: it cannot be tested without writing to the registry.
- P-B4: `Microsoft-Windows-DNS-Client/Operational` was added to the exported logs, after `Windows PowerShell` and before `Security`, so `eventlog_<n>` numbers from n=6 on shift: match exports by name.
  - Test E01d: before, FAIL (`rows=0`); after, PASS (`raw_export=disabled` on this dev PC).
  - The `saved` path for this log was not exercised, because the tool never enables logging.
- P-B6: each manifest entry gets `copy_relative`, the copy's path relative to `evidence_files\`. The absolute `copy` stays for compatibility.
  - The destination is normalized and must stay inside `evidence_files\`, or the copy is refused before anything is written.
  - Test F01j: before, FAIL (`missing`); after, PASS (11 entries resolve to `copy`).
- Stage 1 verification (dev PC, standard user):
  - Static check: 0 problems.
  - Static checker self-tests: 13/13. P-B5 had moved the `dns_cache='captured'` literal that one mutation targets, so the self-test dropped to 12/13; its anchor now targets the remaining `'unavailable'` literal.
  - Full harness: **PASS=59 FAIL=0 SKIP=5 WARN=0**. No leftover test root.
  - Mutants on the stage-1 code (test-only copies, not committed), each detected:
    - mutB5skip (no `budget_skip` issue) → F25 FAIL
    - mutB5trunc (truncation never detected) → U02-over FAIL
    - mutB5conf (`budget_truncation_confirmed` always false) → F25 FAIL
    - mutB4 (DNS-Client log removed) → E01d FAIL
    - mutB6 (absolute `copy_relative`) → F01j FAIL
  - The "escapes evidence_files" refusal has no test: it cannot be reached by construction (relative paths are built from file names).

## v0.2.1-review — owner decisions and specs (2026-11-07, docs only)
No code change: collector and harness are unchanged.
- `docs/plan/STEP2_B0_Handoff_v0.2.md` (replaces v0.1):
  - D-01 is adopted.
  - H-01 is fixed. STEP 2 reads each case-relative path out of the absolute `copy` strings: leftmost `\NIKKE_B0_<ts>_<hex>\evidence_files\`, one original root across all entries, `rel` validated, containment and reparse checks, hash check. Files outside the given case are never opened.
  - A synthetic harness case was moved to another folder and resolved this way: 11/11 entries, all hashes matched.
  - Event logs: rows are not dropped by time any more. Each gets an origin (`collector_self` by PID or content, `concurrent_unattributed` kept for assessment).
- `docs/plan/B0_PB1-PB5_Implementation_Spec_v0.1.md` covers P-B1 (case index without self-reference and an external root hash), P-B2, P-B4 and P-B5 (limit reached vs. truncation confirmed). P-B3 is on hold. P-B6 (`copy_relative`) and P-B7 (runtime info) are new proposals.
- New finding B0-F14 (Medium, code reading, not fixed yet): once a budget is reached, `Store-File` returns without recording an issue. It will be fixed under P-B5 (`budget_skip`).

## v0.2.1-review — final audit (2026-11-07)
Harness (same dev PC, standard user): PASS=54 FAIL=0 SKIP=5 WARN=0 (A01/A02, M01–M03 not run). The full audit record is an internal document (not in the public source tree).
- FIX(High, B0-F01, reproduced): a pipeline stop (Ctrl+C or a host `Stop()`) skips `catch` blocks and runs only `finally`. The summary of such a run said `collection_aborted=false`. Now a run that did not reach the end of the collection steps records `collection_interrupted` and `collection_aborted=true`. New test F24 stops the collector during a 600 MB copy. Before the fix: FAIL (`collection_aborted=False`). After: PASS.
- TESTS: new U01, a Store-File unit test using functions extracted from the AST. A source deleted right after it was read keeps its copy (hash = original bytes), is flagged unstable and is not counted as failed. The suspected loss of evidence (B0-F02) was **not** reproduced, so that finding is withdrawn.
- TESTS: new harness option `-Section <ids>` runs selected sections plus the fixture sections. Mutation runs on test-only copies (not committed): mutF17b (CDXML name-only trust) → F17b FAIL; mutF21 (name-only trust of `Microsoft.PowerShell.Core`) → F21 FAIL; mutU01 (discard a changed source) → U01 FAIL; unfixed collector → F24 FAIL. Each mutant was detected.
- DOC: `docs/plan/STEP2_B0_Handoff_v0.1.md` (draft, no STEP 2 code). It maps the evidence collected to each infection phase, specifies B0 case input and verification for STEP 2, and records differences from the frozen design without changing it.
- Proposed, **not implemented** (owner decision): P-B1 hashes for all case files, P-B2 install discovery from the Uninstall registry, P-B3 debug.log backups, P-B4 DNS-Client/Operational, P-B5 truncation issues.

## v0.2.1-review — A02 stops on unsafe pre-check (2026-11-07)
No production code change. Harness only, **not executed with elevation**.
- New `Test-A02Precheck`. If `list vdisk` fails, or a leftover harness VHDX is attached, A02 is recorded as `FAIL` ("STOPPED before creating a VHDX") and **no** new VHDX is created. Leftovers are still never detached automatically.
- Verified with mocks (diskpart and the collector never executed). Harness A02 section body run unchanged in a mocked environment: 7/7. List failure and leftover each stop with only the list query issued; clean state proceeds; an unconfirmed attach is FAIL. Helper unit tests: 10/10.
- DOC: `tests/ADMIN_TESTS_HYPERV_JA.md` finalized with a go/no-go checklist, an in-VM hash check (tested: it flags changed files), pass criteria, and stop conditions with the action for each.

## v0.2.1-review — A02 diskpart safety fixes before the admin test run (2026-11-07)
No production code change. Harness only, **not executed with elevation**.
- `Get-AttachedB0Vhd` now returns `ok`. A failed or empty `list vdisk` means "state unknown". `Dismount-B0Vhd` reports success only after a *successful* query that no longer lists the VHDX. A diskpart launch failure returns exit -1.
- Consecutive diskpart runs are at least 15 s apart, measured from the end of the previous run with a wait loop (`Start-Sleep` alone woke at 14.9 s in a test).
- A02s only **detects and warns** about leftover harness VHDX files (new status `WARN`, counted in the summary line). Nothing is detached automatically any more.
- Verified with mocked diskpart (diskpart never executed): 10/10. This covers launch failure → -1, the 15 s gap, list failure / empty output → `ok=false`, detach with failing queries → false, still attached → false, confirmed → true, and a non-harness path refused with no diskpart call.

## v0.2.1-review — final-verification harness work (2026-11-07)
No production code change.
- HARNESS: each `# ---- X ----` block now runs as an isolated section. An exception is recorded as `FAIL <id> [section]` with its line number, and the run continues with the next section. Shown with mutant mutC (injected abort): the run completes (PASS=24 FAIL=20 SKIP=5) instead of stopping after F12.
- HARNESS (A02, **not executed: needs elevation**): every diskpart step is checked (create+attach, then partition/format/assign). The new volume is verified (letter, NTFS, label `B0SMALL`, ≤130 MB) before the collector runs. Detach is verified with `list vdisk` (3 tries); if it still fails, the test root is kept and manual steps are printed. Stale harness VHDX files from an interrupted run (exact `X:\B0Test_<8 hex>\small.vhdx` only) are detached first (A02s). A01 and A02 are isolated from each other. The path regex was checked against sample `list vdisk` lines only.
- DOC: `tests/ADMIN_TESTS_HYPERV_JA.md`, the plan for running A01/A02 in a disposable, network-less Hyper-V VM (not carried out; needs owner approval).

## v0.2.1-review — independent review (ChatGPT, PR #1) fixes (2026-11-07)
Harness after these fixes (same dev PC, standard user): PASS=52 FAIL=0 SKIP=5 (A01/A02, M01–M03 not run).
- FIX(High, C-01): removed the name-only trust for a loaded module called `Microsoft.PowerShell.Core` (the real one is a snap-in and never appears in `Get-Module`; a same-named module could be imported from any folder — reproduced). New test F21.
- FIX(High, C-02): no unqualified command runs before the shadowing check (`Microsoft.PowerShell.Core\Set-StrictMode`, .NET constructors instead of `New-Object`). Shown by a mutation test: putting back the unqualified `New-Object` makes F22 fail. The check now reads only the existing `alias:`/`function:` entries instead of `Get-Command`, so it no longer imports modules while it runs. **Correction:** an earlier note said the `Get-Command` version let module code call planted functions during the check. A mutation test with global-scope `New-Object`/`Set-StrictMode` did **not** reproduce this, so that claim is withdrawn. Other command names were not tested. Residual: functions with non-critical names can still run when Windows modules load later, so always start a new `powershell.exe -NoProfile -File` process.
- FIX(High, C-03): an exception during collection now still writes the summary, sets the new summary key `collection_aborted=true`, and exits 1 (it used to exit 0). Exit codes: 0 = ran to the end (still check `risk_status`), 1 = refused or aborted.
- FIX(Medium, C-06): the case folder is created with its protected DACL in the same call (`Directory.CreateDirectory(path, DirectorySecurity)`), so there is no window with inherited permissions. Owner, protection, SIDs, rights and inheritance are re-read and verified, and the folder is removed if they don't match. Same-user malware tampering is still out of scope.
- FIX(Medium, C-08): if the `Win32_Volume` check fails, the collector stops before writing (fail closed). Before, it only recorded an issue and skipped SUBST detection.
- TESTS: F06 now checks owner, SIDs, rights and inheritance (not just the rule count). F15 requires `saved` plus a hash-matching `.evtx` that Get-WinEvent can read. F16 requires `coverage.dns_cache=captured` and `dns_cache.json`. F17 also requires exit≠0. New F17b (planted `Get-DnsClientCache`). F19 separates three cases: killed mid-copy, completed first (hash checked), exited with an error. F01i checks `collection_aborted=false`. Cleanup retries on `.evtx` handle locks. The stale "NOT YET EXECUTED" header is updated.
- VERIFY (review round 2, mutation tests on test-only copies, never committed): the harness was run with `-Collector <mutant>`. mutA (unqualified `New-Object` before the check) → F22 FAIL `New-Object:FROM_COLLECTOR` (detected). mutB (old `Get-Command` check) → F22 PASS (no planted call from the collector; see the correction above). mutC (F23: `throw` injected after launcher logs) → exit 1, `collection_aborted=true`, debug.log still copied, later artifacts not collected, sources unchanged.
- TESTS: F22 now plants functions in the **global** scope (like a tampered profile). Refusal-reason matching joins the wrapped console lines first (a long collector path made F14 fail falsely). F01h no longer crashes when `temp_current.json` is missing. Known limit: on a collector that aborts early, the harness still stops at the first missing artifact (`event_log_coverage.json`) after F12. The run is still reported as FAIL.
- Not adopted as tests (need production test hooks or system changes): F23 (injected mid-run exception), F27 (WMI failure / SUBST), F28 (negative ACL fixture), A03, M04.

## v0.2.1-review — first Windows harness run fixes (2026-11-07)
Executed `tests/Test-B0Collector.ps1 -IAmOnADisposableTestVM` on a clean dev PC (Windows 10 22H2, Windows PowerShell 5.1 x64, **standard user**, harmless fixtures only). Before these fixes the collector aborted on every run before collecting anything. After: PASS=48 FAIL=0 SKIP=5 (A01/A02 admin tests and M01–M03 manual tests not run).
- FIX(Critical, collector): `Assert-TrustedSession` treated Windows' own CDXML commands (`Get-DnsClientCache`, `Get-NetTCPConnection`, `Get-NetUDPEndpoint`, `Get-ScheduledTask`) as shadowing, because they are Functions by design. A Function with these names is now accepted only from the expected module (DnsClient / NetTCPIP / ScheduledTasks) loaded from a trusted module root; every other alias/function/filter (checked with `-All`) still aborts.
- FIX(Critical, collector): the loaded-module check rejected the Windows binary module `CimCmdlets` (manifest under `$PSHOME\Modules`, DLL in the GAC). Accepted only when ModuleBase is under a trusted root **and** Path is under `<Windows>\Microsoft.NET\assembly`.
- FIX(High, collector): `[Math]::Min(512MB,[long]...)` bound to the Int32 overload and threw for the default `-MaxTotalMiB 3072`.
- FIX(High, collector): case-folder ACL failed for a standard user on folders without WRITE_OWNER (e.g. under a volume root). The owner is rewritten only if it is not already the current user; the protected 3-rule DACL is unchanged.
- TESTS(harness): F13a–e, F14, F17, F18a now require the expected refusal message (exit≠0 alone passed for the wrong reason); F16 requires the collector to complete; F19 fails instead of SKIP when the collector exits early; trailing `\` in quoted arguments is doubled (F13b); empty secret-scan results wrapped in `@()` (StrictMode); dummy `tbs_browser` output redirected.

## v0.2.1-review (pre-release; 2026-11-07) — Claude Code review fixes, Windows NOT yet executed
- FIX(High): `Collect-ProfileArtifacts` called undefined `Collect-Temp` → every run aborted after the tbs_cache step, so Chrome persistence DLL / Chrome remnants / Temp metadata / other profiles / Prefetch / SRUM copy were never collected. Now calls `Capture-Temp`.
- FIX(Critical): trusted system paths (`wevtutil.exe`, Windows, Program Files, hosts, Prefetch, SystemDrive) are taken from Windows APIs instead of user-overridable environment variables; module auto-loading is restricted to `$PSHOME\Modules` and `Program Files\WindowsPowerShell\Modules` for this process; aborts if script commands are shadowed by aliases/functions or untrusted modules are already loaded; aborts in Constrained Language Mode (no bypass).
- FIX(High): launcher log counters count successful copies only (v0.2 reported success after a failed copy). New summary fields: `launcher_debug_logs_copied`, `launcher_tinyget_files_copied`, `chrome_persistence_files_copied`, `security_product_blocked_files`, `destination_space_exhausted`, `running_targets_override`. `risk_status` is PARTIAL when debug.log was not copied.
- FIX(High): collection order — launcher debug.log/tinyget first, then HSTS/LevelDB/Code Cache/Chrome persistence/Temp names, then event logs, then bulk HTTP cache. debug.log has its own cap `-MaxLauncherLogMiB` (default 2048).
- NEW(Medium): refuses to start while `nikke_launcher*`, `tbs_browser`, `intl_service` or `chrome` run (nothing is stopped); explicit `-AllowRunningTargets` override is recorded.
- NEW(Medium): destination free-space guard (64 MiB reserve) for files and .evtx; copying stops cleanly when exhausted.
- NEW(Medium): files blocked by a security product (ERROR_VIRUS_INFECTED/DELETED) are counted separately with a warning that the original may have been quarantined.
- FIX(Medium): Chrome Application remnants now include `platform_experience_helper.dll` and `PlatformExperienceHelper` sub-folders; relative paths no longer collide.
- FIX(Medium): SUBST/virtual drive letters are refused as destination (Win32_Volume check); warning when destination shares a volume with a Launcher source.
- FIX(Low): source re-hash and all hashing use a FileShare.ReadWrite|Delete stream (no `Get-FileHash` dependency); size mismatch marks the source unstable; orphaned `wevtutil` is killed on abort; Prefetch list adds INTL_SERVICE/CMD/CURL/CERTUTIL/BITSADMIN; `$profile` automatic variable no longer shadowed.
- TESTS: `tests/static_check.py` (+13 mutation tests, runnable without Windows) and `tests/Test-B0Collector.ps1` (Windows VM harness with harmless fixtures; NOT executed yet).

## v0.2.0 (pre-release; 2026-11-07)
- v0.1と異なり、Launcherログは有界自動探索＋手動指定。未解決を危険な欠落として警告。
- Chrome永続化候補のファイル原本を限定コピー。別SIDの限定収集とHKUロード済みハイブ確認をオプトインで追加。
- DNS/TCP/UDP、全プロセスの限定メタデータ、サービス、タスクを`private`へ保存。Tempはデフォルトで名前だけ。
- `.evtx`はデフォルトで試行し、最大サイズとプロセスタイムアウトを設定。Securityログは明示選択。
- コピーは一時ファイルに行い、転送中SHA-256を計算してハッシュ一致後に確定。失敗時は部分ファイルを除去し、失敗台帳に記録。
- USN、ライブSRUM、RAM、ディスクイメージは依然として未対応。取得できた範囲しか主張しない。
- Windows実機検証は未完了。一般配布・感染端末での即時実行は推奨しない。
