# Locard 6.207 — Semantic Freedom and Temporal Retrieval

## Inspected baseline and root causes

December 8, 2026. Started with clean committed 6.206 `5f1580c`. Source version is now **6.207**, solely in `pyproject.toml`. No private production evidence or provider was accessed. Private-case omissions cannot be attributed to particular records without inspecting that case; the source defects below are independently reproduced with synthetic evidence.

| Source-confirmed restriction | Correction |
|---|---|
| `assistant_intake.CLASSIFY` required numeric wording, and `assistant_temporal.resolve_proposal` required equality with a digit-only parser. | Existing classifier interprets natural durations into a structured number of seconds; validation checks type, positivity, representability, and reliable numeric contradictions. |
| `duration('1.5 hours')` returned **18,000**, capturing the digit after the decimal point. | Decimal-aware numeric consistency check returns **5,400**. Compound numeric units sum without substring matching. |
| Proposed families had to equal literal family words, including an empty literal set. | Inferred families are allowed within approval. Named retrieval constraints still bind; artifact names used only in a before/after anchor are not automatically retrieval-family restrictions. |
| Generic temporal retrieval used the first five ascending timeline observations per family. | Preceding queries use descending timestamps; following queries retain ascending order. Actual browser download/visit filters apply before pagination. |
| Ranking only saw those initial candidates and used EID tie-breaks. | Objective-aware candidate acquisition precedes ranking; comparable candidates preserve retrieval-proximity order. Repeated visit URLs can be deferred without deleting identities. |

Application paths below are under `forensic_assistant/`. Implementation evidence: `conversational_ai/assistant_temporal.py` (`duration`, `explicit_families`, `resolve_proposal`, `execute`, `select_candidates`), `assistant_intake.py` (`CLASSIFY`), `assistant_routing.py` (`classify`), `contracts.py` (`SCHEMAS`), and `retrieval/evidence.py` (`EvidenceQueries.search`).

## Security versus semantic interpretation

The application still enforces registered tool names, closed argument schemas, explicit source/family approval, approved time boundaries, pinned read views, read-only access, original evidence checks, provider disclosure approval, journal integrity, resource accounting, interruption and cleanup. A model-proposed objective is not authorization. SQL ordering uses a validated `asc`/`desc` enum, never model-generated SQL. Default ordering for existing callers remains unchanged; only timeline accepts the new optional `temporal_order` argument.

Semantic understanding remains with the existing classifier. `assistant-intent-v4` adds `duration_requested` to the temporal descriptor and additional objective names; historical v1–v3 routing stays compatible. Exact structural keys, types and allowed objectives are validated. Unsupported focused objectives produce a limitation before retrieval, never a silent unrelated search.

Duration examples such as five minutes, half an hour, an hour, one and a half hours, ninety seconds and two hours and thirty minutes can be accepted from the model. No handwritten word-number parser generates these values. The optional numeric check catches contradictions in supported digit/decimal expressions. Positive whole seconds are the supported representation; fractional-second requests require clarification. Duration overflow is rejected, and actual timestamp arithmetic is checked before dispatch. A requested but unresolved duration does not fall back to five minutes. The five-minute default applies when no duration was requested. Interpretation and effective/clipped interval remain visible for analyst correction; semantic correctness is not claimed merely because a proposal is structurally valid.

Selected families are distinguished from available and authorized families and named constraints in diagnostics. Reliable named restrictions remain checked. This is not a complete deterministic negation/constraint parser: ambiguous natural restrictions should be clarified by the classifier. Every proposed family remains within the authorization regardless of the wording.

## Objective-specific retrieval and ordering

Supported focused objectives are `browser_downloads` and `browser_navigation`, alongside general preceding/following activity and possible origin. They use the existing registered `timeline` service with `browser_kind=download` or `visit`. The underlying browser predicate selects retained artifact types, not URLs containing the word “download.” Download questions never substitute Registry or ordinary visits. Simple listings can set `interpret=false` after classification; no inference is required merely to format those results.

General/possible-origin requests split Browser acquisition into separately filtered download and visit pages. Other selected available families retain their existing timeline predicates. Each query retains the existing five-observation page and worker limits; this release does not globally increase page size or context capacity. All intervals remain within approved source/time scope. Source metadata is not independent proof of host identity.

`EvidenceQueries.search` orders preceding pages by original timestamp descending, with deterministic evidence-ID/slot ties; following pages remain ascending. Offset continuation retains the exact filters and order. Timeline observations may include multiple slots of one record, so pages are not promises of five unique records. No exact total/count scan is added. Index availability and query performance depend on the case; no real-case performance claim is made.

Candidate ranking preserves existing registered signals, command availability, execution features and substantive fields. Actual download category contributes objective relevance. Equal-priority ties preserve the acquired proximity order. Similar URL visit previews are deferred behind distinct observations; all original IDs remain in the search cursor. No family quota is imposed and no original record is deleted, merged or promoted into a causal finding. Deferred records and additional pages are available with `/more` or the numbered continuation action. The initial selected subset is displayed chronologically.

Original hydration remains bounded. Initial and continued temporal pages use the existing 40-field original projection, retaining available destination, URL/referrer, clocks, status, size and context fields. Missing/truncated fields remain limitations, not fabricated values. Original values and provenance are unchanged. Retained original-page reuse and equal SI/FN anchor consolidation from 6.206 are preserved.

## Coverage, interpretation and negatives

Results separately record selected objective, interpreted duration, named versus inferred families, candidate order, per-family/category returned counts, unique retrieved candidates, initial omissions, ranking reasons and continuation. These are bounded candidate counts, not full-case totals. Existing turn/provider metrics retain request/token usage and durations; exact values and arguments remain inside authorized journals. Synthetic reports are safe fixture data.

Focused statuses distinguish matching records, search failure, unavailable evidence, no performed search, incomplete retrieval and a completed supported empty search. A completed empty download query means no matching retained observations in the searched scope, not that no historical download occurred. A visit is not a download; a download record is not proof of successful completion. Failed or omitted searches cannot support a negative conclusion.

Optional interpretation receives current original pages, historical anchor/security observations, objective, actual interval, candidate/omission counts and coverage. It does not receive the entire history. Original support remains subject to the existing disclosure/grounding controls. Citations and temporal proximity do not establish causation.

## Unsupported capabilities and limitations

Focused process-creation, command-execution, security-control, filesystem-creation/modification and persistence objective names can be recognized but are explicitly reported as unsupported by this focused temporal adapter. Existing independent registered services remain available; this release does not invent cross-service predicates or silently broaden the objective. General temporal investigation still retrieves those families when appropriate and authorized.

The first answer is selective. Near-anchor ordering and download filtering solve the initial-page blind spot, not exhaustive relevance. Records outside the acquired pages require continuation. URL similarity deferral is presentation prioritization, not evidence deduplication; meaningful original differences remain inspectable. Natural-language model quality, real-case latency and semantic misinterpretation remain live acceptance concerns.

## Validation

Development checks: the final new semantic/retrieval set passed **22 tests in 17.00 seconds**; the existing timeline responsiveness suite passed **24 tests in 6.65 seconds**. The earlier combined temporal set passed 31 tests before the final fixture expansion. These are overlapping focused checks, not a full repository suite. A final isolated semantic/validation check passed **31 tests (2 worker scenarios deselected) in 1.83 seconds**, including numeric alternatives and comma-decimal forms that must not be misparsed. This final numeric-check refinement does not add a word-number parser.

The standalone retained diagnostic exited 0 with **45/45 invariants** (8 original, 10 path, 13 temporal, 14 crowded-retrieval). Its new scenario recorded:

| Synthetic turn | Model requests | Operations | Wall time |
|---|---:|---:|---:|
| General possible-origin request | 2 | 10 | 2.261 s |
| First focused five-minute download request | 1 (classification only) | 3 | 1.011 s |
| Equivalent numeric five-minute request, originals retained | 1 | 1 | 1.011 s |
| Decimal 1.5-hour request | 1 | 1 | 0.956 s |
| Compound two-hour-thirty-minute request | 1 | 1 | 1.040 s |
| Completed empty following-download query | 1 | 1 | 0.606 s |

These timings include mock inference and synthetic data only; they do not measure actual provider quality or private-case performance. All eight added downloads remained reachable through continuation; page visits did not become download findings. The original diagnostic retains its deliberate invalid EVTX-basename rejection; the new fixture has no tool failures.

The requested existing **222-test collection plus 22 new tests passed: 244/244 in 471.01 seconds (7 min 51 s)**. The final numeric consistency-check refinement made while that collection ran is separately covered by the 31-test check above. No full-repository suite was run.

`git diff --check` passed. Isolated-profile launcher output confirms **Locard 6.207**. Both documented PowerShell blocks parse without errors; the separate-checkout pull/archive block was not executed during development. Local ignored results: `.local6207-acceptance.log`, `.local6207-diagnostic.log`, and `.local6207-diagnostic/report.json` with detailed synthetic conversation/metrics subdirectories. No private evidence, actual transcripts, provider settings or credentials were accessed or modified. No commit or push was performed. Live model reasoning quality remains pending analyst acceptance. The retained diagnostic now adds a crowded synthetic scenario with ten early visits, eight later downloads, a nearest-anchor download, ordinary and suspicious process observations, an unrelated Registry key, a file creation anchor and historical security event. It verifies semantic/numeric/decimal/compound duration behavior, actual download predicates, nearest-first retrieval, distinct visits, substantive originals, numbered continuation, qualified empty search, preserved history, unchanged evidence SHA-256, independent deterministic reconstruction and worker closure.

Existing tests asserting rejection of every spelled-out duration or inferred Browser family were stale under the explicitly approved semantic change. Those expectations were updated; unauthorized families, explicit restrictions, malformed durations and canonical security assertions remain tested. Development also caught and fixed an EID ranking tie that displaced the closest download, and a synthetic Registry fixture missing its hive metadata (no production repair was needed for the fixture).

Changed production: `assistant_intake.py`, `assistant_routing.py`, `assistant_temporal.py`, `assistant_search.py`, `contracts.py` (under `conversational_ai/`), and `retrieval/evidence.py`. Also changed version, ignore exceptions, retained diagnostic entry point and focused tests; added `scripts/diagnose_temporal_retrieval.py`, `tests/test_semantic_temporal_retrieval.py`, and this document.

## Offline Windows acceptance

After your manual commit/push, run this complete block in the clean separate checkout using its existing regular Python environment. It preserves failures and verifies ZIP entry sizes and SHA-256. It does not use private cases or live providers. Full synthetic journals remain in the printed scratch directory outside the compact report ZIP.

```powershell
Set-Location 'C:\tmp\locard'
$out = Join-Path $env:TEMP ('locard-6207-' + [Guid]::NewGuid().ToString('N'))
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
    if ($version.exitCode -ne 0 -or (Get-Content (Join-Path $out 'version.txt') -Raw) -notmatch '\b6\.207\b') { throw 'Expected source version 6.207.' }
    $results += Run-Check 'focused-tests' 'python' @('-m','pytest','tests/test_question_acquisition.py','tests/test_conversational_continuity.py','tests/test_investigative_routing_retrieval.py','tests/test_collaborative_investigation.py','tests/test_assistant_mode.py','tests/test_assistant_intake.py','tests/test_assistant_continuity.py','tests/test_preliminary_investigation.py','tests/test_conversational_ai.py','tests/test_conversational_provider.py','tests/test_local_context.py','tests/test_local_parity_bootstrap.py','tests/test_temporal_objectives.py','tests/test_semantic_temporal_retrieval.py','-q','--tb=short','-p','no:cacheprovider','--basetemp',(Join-Path $out 'test-temp'))
    $results += Run-Check 'synthetic-collaboration' 'python' @('scripts\diagnose_question_acquisition.py','--output',(Join-Path $out 'synthetic'))
    foreach ($name in @('report.json','synthetic-conversation.txt')) {
        $report = Join-Path (Join-Path $out 'synthetic') $name
        if (Test-Path -LiteralPath $report) { Copy-Item -LiteralPath $report -Destination $out }
    }
    foreach ($name in @('metrics.json','temporal-conversation.txt')) {
        $report = Join-Path (Join-Path $out 'synthetic\temporal') $name
        if (Test-Path -LiteralPath $report) { Copy-Item -LiteralPath $report -Destination $out }
    }
    foreach ($name in @('metrics.json','conversation.txt')) {
        $report = Join-Path (Join-Path $out 'synthetic\temporal-retrieval') $name
        if (Test-Path -LiteralPath $report) { Copy-Item -LiteralPath $report -Destination (Join-Path $out ('retrieval-' + $name)) }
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

## Analyst-controlled live acceptance

Only the analyst runs this after reviewing offline results. Review the selected provider and approval; real evidence disclosure can incur provider costs.

```powershell
Set-Location 'C:\tmp\locard'
python locard.py --version
$casePath = Read-Host 'Case database path'
$sourceId = Read-Host 'Approved source ID'
$start = Read-Host 'Approved UTC start (ISO 8601)'
$end = Read-Host 'Approved UTC end (ISO 8601)'
python locard.py --db $casePath investigation chat --mode assistant --source $sourceId --start $start --end $end
```

Select the relevant original security observation, ask when its referenced file was created, then compare:

- `What happened immediately before the script was created, and could it explain its origin?`
- `Were any files downloaded during the five minutes before the script was created?`
- `Were any files downloaded during the 5 minutes before the script was created?`
- `Were any files downloaded during the 1.5 hours before the script was created?`
- `Were any files downloaded during the two hours and thirty minutes before the script was created?`

Use `/details` to confirm `browser_kind=download`, interpreted seconds, effective interval, original fields, omissions and continuation; inspect actual download completion/status rather than assuming success. Use the displayed continuation number or `/more`. Compare a deliberately Browser-only restriction and an unsupported focused objective: no unauthorized family or silent generic substitute should execute. Model wording and request counts are observations to review, not guaranteed by the mock diagnostic.

No full-repository suite, live provider, private evidence access, commit or push is authorized by this document or was performed during development.
