# Locard 6.206 — Investigative Objectives and Temporal Investigation

## Inspection baseline and confirmed causes

Inspected December 8, 2026, from clean committed 6.205 `e0540b7`. The working tree implements 6.206; `pyproject.toml` remains the version authority. No private case or live provider was accessed. The reported private run was not independently replayed; the following causes are source-confirmed and reproduced with synthetic originals.

| Failure | Source-confirmed cause | Correction |
|---|---|---|
| Compound question repeated creation lookup | `conversational_ai/assistant_files.plan` preceded classification and recognized creation wording without accounting for a richer objective. | Conservative file fast path declines semantic questions; existing `assistant_routing.classify` handles them. |
| Five original inspections without retrieval | `Assistant.execute` previously hydrated an original page and up to four more pages, then required a single timestamp slot irrespective of meaning/equal values. | Objective-specific original timestamp selection, hash-checked retained-page reuse and explicit timestamp choices. |
| Zero-second self-comparisons | File acquisition used the selected record as the historical comparison target even when the selected record was itself the new file result. | Exclude automatic same-EID comparisons; retain the earlier original security event separately. |

All source paths below are relative to `forensic_assistant/` unless otherwise indicated. These changes do not establish that a private clock was reliable or that any download caused execution.

## Routing and state

`assistant_files.plan` still handles clear retrieval/creation requests without inference, preserving 6.205 exact-only and qualified path alternatives. Open-ended temporal, origin and relationship questions yield to the existing classifier, not a new planner. The small conservative boundary is not a general language interpreter.

`assistant_intake.CLASSIFY` and `assistant_routing.classify` accept `assistant-intent-v3`, retaining v1/v2 compatibility. The extra temporal descriptor separates anchor meaning, direction/objective, explicit family constraints, requested duration and interpretation requirement. Existing candidate IDs, evidence references, authorization and explicit-entity compatibility checks remain enforced. A model cannot invent a numeric duration or discard an explicitly named family. Numeric seconds/minutes/hours are supported; ambiguous or spelled-out durations request clarification instead of silently using a different interval.

File acquisition retains the original subject, creation/modification objective and historical event independently of the selected MFT record. Numbered temporal actions use that context without classification. Different timestamp choices retain the pending original question and interpretation requirement. A timestamp choice may therefore invoke interpretation, but does not classify again.

## Temporal acquisition and original authority

`assistant_temporal.original` selectively reads an intact completed `preliminary_original(limit=40)` result through the existing indexed workspace and journal offsets. It verifies session/read-view binding, guarded directory, stored event hash, recomputed event hash, event type and original EID. If no such result is retained, it invokes the existing original service once. Historical AI prose is never an original source. The original worker result remains unchanged for provider disclosure validation.

`anchors` selects intact original fields carrying appropriate timestamp meanings. Creation excludes modified/accessed clocks and generic record-summary timestamps. Download start/end remain distinct. Event anchors use the event timestamp. Equal normalized clock values consolidate into one retrieval anchor while preserving every supporting original pointer, value and meaning. Equal values do not establish independent corroboration or clock accuracy.

Different eligible values produce numbered meaning/time choices, with the original evidence reference available in the result. Missing meanings produce a specific limitation and suppress the unusable before/after action. Only supported individual-clock choices are offered; no speculative “both” action exists.

`assistant_temporal.execute` reuses registered `timeline`, `preliminary_original`, existing `rank_candidates`, cursor continuation and the existing no-tool `assistant_collaboration.explain` path. The existing symmetric `around` service is unchanged. Directional searches use half-open intervals, excluding the anchor instant, with a visible default of 300 seconds. Explicit numeric durations remain intact and requests are clipped to approval; out-of-scope anchors or empty intersections do not dispatch.

Searches use authorized sources actually attached to the anchor and available approved families (or explicit family constraints). Source identity is not verified host identity. Each timeline page retains existing bounds and coverage. Ranked candidates are hydrated within existing four-record answer capacity, then displayed chronologically. No family quotas, new timeout, context capacity, provider settings or unrestricted search loop were introduced. `/more` uses existing cursors and excludes the anchor itself; continuation does not automatically repeat interpretation.

The result preserves requested/effective intervals, original anchor meanings, newly retrieved versus historical observations, coverage, deterministic elapsed relationships and limitations. Interpretation receives these originals and the question/subject; citations do not validate causal entailment. A possible origin remains an unverified explanation, not proof of process-to-file attribution. Explicit legitimate within-record calculations remain available; only irrelevant automatic self-correlations are excluded.

## Diagnostics and limitations

Existing per-turn metrics, operation results/timings and provider timings are reused. Added metrics record routing/fast-path disposition, objective, anchor-candidate count/equal-value consolidation, clipping and original-page reuse. Exact intervals, field meanings, coverage and derived supports remain in authorized result events and `/details`; synthetic `metrics.json` collects turn/provider/temporal timings and reuse counts. Mock token counts are not live performance measurements. The temporal phase duration includes hydration and optional interpretation; component operation/provider events permit separate inspection.

The first temporal page is selective, not exhaustive. Ranking cannot surface records beyond fetched pages; coverage and continuation remain essential. Retained bounded original pages can omit a needed timestamp; `/original` remains available, and the application does not guess. Clock skew, unknown timezone, metadata changes, partial sources and missing logs cannot establish causality or absence. No new process-to-file attribution service, semantic evidence authority, autonomous investigation engine or broad origin search was added. Model classification/interpretation quality still requires analyst live acceptance.

## Validation

Development validation: 46 focused tests passed in 187.53 seconds; subsequent final objective tests passed **11/11 in 20.42 seconds**. These overlap and are not a full-suite count.

| Final check | Recorded result |
|---|---|
| Existing 211-test acceptance collection + 11 new tests | **222 passed in 409.35 seconds (6 min 49 s)**. |
| Final display/temporal subset | **11 passed in 21.29 seconds**; overlapping validation of final subject/window/clock-choice presentation. |
| Final standalone expanded diagnostic | Exit 0; **8 original + 10 path + 13 temporal invariants passed**. |
| Retained-original reuse | **26** hash-checked reuses in the temporal fixture; 48 successful operation timing records captured. |
| Compound preceding/origin question | 2 mocked requests (classification + interpretation), 8 operations, **0.961 seconds** total. |
| Numbered preceding action | 0 requests, 4 timeline operations, no new original inspections, **0.812 seconds** total. |
| Version / formatting | **6.206**; `git diff --check` passed. Both PowerShell blocks parse successfully; the separate-checkout block was not executed. |

Timings are synthetic application timings, not a live model benchmark. The original diagnostic deliberately retains one invalid EVTX-basename `TOOL_REJECTED`; the new temporal fixture has no tool failures. Original synthetic evidence SHA-256 stayed unchanged, independent reconstructions matched, and controlled workers closed. Local ignored records: `.local6206-acceptance.log`, `.local6206-diagnostic-final.log` and `.local6206-diagnostic-final/` (including `report.json` and `temporal/metrics.json`). A default-profile version check emitted an audit-degraded sandbox warning; the isolated synthetic-profile version check completed normally. No audit repair or configuration change was attempted.

No full-repository suite, paid inference, private-case access, commit or push was performed. Live reasoning quality remains pending analyst acceptance.

The expanded retained `scripts/diagnose_question_acquisition.py` includes the existing eight original and ten path invariants and a separate temporal fixture with thirteen invariants. The new fixture contains equal creation clocks, different modification/access clocks, conflicting creation clocks on another file, browser download/navigation, process activity, unrelated maintenance and a retained security event. It checks actual production routing, original disclosure to mocked interpretation, numeric duration preservation, scope clipping, numbered actions, no self-comparison, worker closure, unchanged evidence SHA-256 and equal independent reconstructions. Mock interpretation validates plumbing, not actual model reasoning quality.

Changed files: `assistant.py`, `assistant_files.py`, `assistant_history.py`, `assistant_intake.py`, `assistant_routing.py`, `assistant_search.py`, `assistant_presentation.py`, new `assistant_temporal.py` (all under `conversational_ai/`), `scripts/diagnose_question_acquisition.py`, new `scripts/diagnose_temporal_objectives.py`, new `tests/test_temporal_objectives.py`, `.gitignore`, `pyproject.toml` and this document. Existing forensic/security assertions were not weakened.

## Offline Windows acceptance

After manually committing/pushing, run this complete block in the separate clean checkout with the existing regular Python environment. It retains failures and verifies archived file sizes and SHA-256. It does not use private evidence or paid inference. Full scratch journals remain outside the report ZIP.

```powershell
Set-Location 'C:\tmp\locard'
$out = Join-Path $env:TEMP ('locard-6206-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $out | Out-Null
function Run-Check {
    param([string]$Name, [string]$Program, [string[]]$Arguments)
    $log = Join-Path $out ($Name + '.txt')
    $prior = $ErrorActionPreference
    $code = 1
    try {
        $ErrorActionPreference = 'Continue'
        & $Program @Arguments 2>&1 | ForEach-Object { "$_" } | Out-File -LiteralPath $log -Encoding utf8
        $code = $LASTEXITCODE
    } catch { ($_ | Out-String) | Add-Content -LiteralPath $log }
    finally { $ErrorActionPreference = $prior }
    [pscustomobject]@{check=$Name; exitCode=$code}
}
$results = @()
try {
    $status = Run-Check 'git-status' 'git' @('status','--porcelain')
    $results += $status
    if ($status.exitCode -ne 0 -or ([string](Get-Content (Join-Path $out 'git-status.txt') -Raw)).Trim()) {
        throw 'Checkout is not clean or status failed. Existing work was preserved; no pull attempted.'
    }
    $pull = Run-Check 'git-pull' 'git' @('pull','--ff-only')
    $results += $pull
    if ($pull.exitCode -ne 0) { throw 'Fast-forward pull failed; review retained log.' }
    $version = Run-Check 'version' 'python' @('locard.py','--version')
    $results += $version
    if ($version.exitCode -ne 0 -or (Get-Content (Join-Path $out 'version.txt') -Raw) -notmatch '\b6\.206\b') { throw 'Expected source version 6.206.' }
    $results += Run-Check 'focused-tests' 'python' @('-m','pytest','tests/test_question_acquisition.py','tests/test_conversational_continuity.py','tests/test_investigative_routing_retrieval.py','tests/test_collaborative_investigation.py','tests/test_assistant_mode.py','tests/test_assistant_intake.py','tests/test_assistant_continuity.py','tests/test_preliminary_investigation.py','tests/test_conversational_ai.py','tests/test_conversational_provider.py','tests/test_local_context.py','tests/test_local_parity_bootstrap.py','tests/test_temporal_objectives.py','-q','--tb=short','-p','no:cacheprovider','--basetemp',(Join-Path $out 'test-temp'))
    $results += Run-Check 'synthetic-collaboration' 'python' @('scripts\diagnose_question_acquisition.py','--output',(Join-Path $out 'synthetic'))
    foreach ($name in @('report.json','synthetic-conversation.txt')) {
        $report = Join-Path (Join-Path $out 'synthetic') $name
        if (Test-Path -LiteralPath $report) { Copy-Item -LiteralPath $report -Destination $out }
    }
    foreach ($name in @('metrics.json','temporal-conversation.txt')) {
        $report = Join-Path (Join-Path $out 'synthetic\temporal') $name
        if (Test-Path -LiteralPath $report) { Copy-Item -LiteralPath $report -Destination $out }
    }
    $results += Run-Check 'diff-check' 'git' @('diff','--check')
    $results += Run-Check 'git-head' 'git' @('rev-parse','HEAD')
} catch {
    ($_ | Out-String) | Set-Content -LiteralPath (Join-Path $out 'acceptance-error.txt') -Encoding utf8
    $results += [pscustomobject]@{check='acceptance';exitCode=1}
} finally {
    $results | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $out 'results.json') -Encoding utf8
    $files = @(Get-ChildItem -LiteralPath $out -File)
    $archive = $out + '.zip'
    Compress-Archive -LiteralPath @($files | ForEach-Object FullName) -DestinationPath $archive
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($archive)
    try {
        if ($zip.Entries.Count -ne $files.Count) { throw 'ZIP entry-count mismatch.' }
        foreach ($file in $files) {
            $entry = $zip.GetEntry($file.Name)
            if ($null -eq $entry -or $entry.Length -ne $file.Length) { throw 'ZIP size mismatch.' }
            $stream = $entry.Open(); $sha = [Security.Cryptography.SHA256]::Create()
            try { $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') }
            finally { $stream.Dispose(); $sha.Dispose() }
            if ($hash -ne (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash) { throw 'ZIP content hash mismatch.' }
        }
    } finally { $zip.Dispose() }
    Write-Host ('Verified report archive: ' + $archive)
    Write-Host ('All outputs, including synthetic scratch data: ' + $out)
}
if ($results | Where-Object exitCode -ne 0) { Write-Warning 'Review failures before live acceptance.' }
```

## Separate analyst-controlled live acceptance

Only run this after reviewing the offline results. This procedure can disclose evidence to the explicitly approved provider; no live call was made during development.

```powershell
Set-Location 'C:\tmp\locard'
python locard.py --version
$casePath = Read-Host 'Case database path'
$sourceId = Read-Host 'Approved source ID'
$start = Read-Host 'Approved UTC start (ISO 8601)'
$end = Read-Host 'Approved UTC end (ISO 8601)'
python locard.py --db $casePath investigation chat --mode assistant --source $sourceId --start $start --end $end
```

Review the actual authorization before approving. Select the relevant original security observation using its displayed alias, then ask:

1. `When was the referenced script created?` — expect the preserved deterministic file retrieval/path qualification and zero classification inference.
2. `What happened on the machine immediately before the script was created? Is there evidence explaining where it came from?` — expect classification, an original creation anchor, bounded preceding retrieval and qualified interpretation.
3. Select the displayed preceding-activity number — expect no classification and no redundant five-page original inspection.
4. `What happened during the 15 minutes before this file was created?` — inspect the exact requested/effective interval and clipping.
5. `What happened after this file was created?` — expect following activity, not another creation lookup.
6. Select a record with distinct creation clocks and ask the preceding question — choose the actual displayed clock number, without guessing an alias or timestamp.
7. Use `/details`, `/original`, `/more` and `Summarize our findings` to review original supports, continuation, historical security context and uncertainty.

A successful live acceptance must not present temporal proximity as proof of delivery or successful execution. Review actual model request accounting and journal metrics; synthetic results are not a promise of live model quality.
