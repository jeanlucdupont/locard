# Locard 6.201 — Investigative routing, retrieval and presentation

December 7, 2026. Inspected baseline: committed 6.200, `389f4a7`. This document describes the uncommitted 6.201 implementation. Manual acceptance is pending. No private case, installed model or paid provider was used.

## Diagnosis: what is established

| Layer | Source-confirmed 6.200 behavior | Consequence and limits of diagnosis |
|---|---|---|
| Routing | `assistant_routing.classify` recognized a narrow literal command form; `compatible` rejected a new entity classified as continuation. | An explicit new search could unnecessarily use inference and then be refused. The private run's classifier response was not inspected. |
| Retrieval planning | `Assistant.execute` sent exploratory questions to `preliminary.prepare`'s broad family sweep. | A focused question classified as exploratory repeated broad discovery. Retaining the question in a prompt did not make the queries subject-specific. |
| Executable matching | `EvidenceQueries._where` already matches `process` basenames against normalized evidence objects, including full-path images. | **Full-path storage alone does not explain the live zero result.** Synthetic comparisons confirm existing basename matching. Missing image objects, unmapped EventData, scope and source attribution remain possible live explanations. |
| Selection | `preliminary.prepare` used service/source round-robin, then hydrated four candidates. | A fifth relevant record could lose to an ordinary earlier service result. Whether the private case's principal records entered the candidate set remains unknown. |
| Hydration | `Tools.preliminary_original` interleaved generic field categories, with every `/detail/` leaf competing as artifact detail. | MFT IDs, attributes and timestamp metadata could crowd out filenames and reconstructed paths. |
| Presentation | `assistant_presentation.render` exposed raw timestamp metadata; action generation offered generic process services. | MFT pages could be difficult to identify and suggest inapplicable commands. No reproducible source-code mojibake was found. |
| Performance | Existing worker operation durations and execution-population cache telemetry were already recorded. | The reported 263/107 seconds cannot be assigned to particular private queries without that run's diagnostics. This release does not claim a real-case speedup. |

Execution remains `Assistant.ask → routing → existing service → prepare/operation → supervised Tools → EvidenceQueries/Discovery/execution discovery → original pages → optional explain → render`. Existing source/time approval, pinned read view, journal-first workspace projection, original-result digests and provider admission remain authoritative. No new investigation engine or evidence store was introduced.

## Implementation

### Routing and search meaning

`assistant_objectives.route` implements a conservative retrieval-command grammar. It uses the existing intent structure: service/objective, typed literal indicators, current approved scope and evidence reference. Routing origin distinguishes deterministic retrieval from a focused question requiring interpretation. Unknown modifiers, explicit extra constraints and ambiguous language fall back to the existing classifier; they are not silently discarded by the grammar.

- Find/search/show/list/retrieve executable observations start a new search, even with active continuation state. Literal retrieval makes no model request.
- A focused suspicious-execution question retrieves the named subject before one interpretation request. `PowerShell` in an execution question denotes the registered shell names `powershell.exe` and `pwsh.exe`, not a case-specific indicator.
- Download listing, an explicit E-reference command-line request, selected-file timing and two-reference elapsed-time calculation use existing deterministic services.
- Ambiguous questions retain the classifier and compatibility checks. Numbered actions still bypass classification. Investigator assertions/corrections and historical aliases remain available.

`process` and `path` semantics are unchanged. The conversational tool schema now exposes the existing `process_exact` query: case-insensitive basename convenience (optional `.exe`) or normalized full-path matching. Prefetch matches its represented executable, not arbitrary referenced files. A basename is not a unique file/process identity.

The plan separates image matches from explicit `evtx_text`/`defender_text` searches. For PowerShell, the existing PowerShell image/script-content selector is also used. Text matching never becomes implicit behavior of the old `process` filter. Registered execution-behavior discovery supplies relevant feature-ranked candidates; compatible population caches are reused. Focused requests do not sweep unrelated Browser/MFT/Registry families.

Pages label registered process creation, script content, security-control actions, Prefetch execution indicators and metadata/reference limitations. These labels reuse existing provider/channel-qualified rules. A command mention, a blocked action, a Prefetch referenced file or an MFT name does not establish successful script effects. Coverage remains limited to retained, authorized evidence.

### Ranking, originals and continuation

`rank_candidates` uses recorded-security-alert metadata, registered heuristic matches, existing execution-feature counts and substantive available fields, with stable evidence-ID ties. Duplicate candidates collapse by original ID. Artifact-family quotas are not used. The ranking is a review preference, not a maliciousness score. Existing four-original briefing selection and resource limits remain; omissions are explicit.

`Tools.semantic_page` selects original field pointers/unchanged values with artifact-relevant identities before low-value timestamp metadata. Selected EventData name/ordinal/value triples and event identity are retained atomically. Exact duplicates of an eligible normalized scalar do not displace other original fields; their untouched triples remain available through ordinary original pagination. Filename, reconstructed path and path status, file size, commands, images, parent/user information, browser destinations/URLs/status and Registry key/value data take precedence. A normalized timestamp within the approved window is preferred when reserving the timestamp slot. Qualified normalized times remain visible; ordinary `show_evidence` pagination is unchanged. Worker-result digest validation still covers the exact page before disclosure.

`assistant_search` now retains continuation for all preliminary discovery services, not just `search_evidence`. It preserves service arguments and uses each service's offset or EVTX/object cursor. Consumed cursors are persisted before rendering. No new inference or authority is introduced by `/more`.

### Presentation and negative answers

The normal view emphasizes substantive fields and semantic labels. EventData displays its original field name and value rather than ordinal bookkeeping. Identical timestamp values share a line while retaining all returned meanings. Raw FILETIME/encoding/precision metadata remains in `/details` and ordinary `/original` pages. Missing identifying fields are reported rather than invented.

Actions derive from available fields. Command/parent actions are absent for metadata-only MFT pages. Original inspection, interpretation and summary remain available; surrounding-time actions still require a usable anchor. No unsupported correlation service is advertised as executable.

Failed searches, unavailable families, incomplete pages and omitted hydrated evidence remain distinct. A completed page is not an exhaustive case search. The AI receives the actual queries, reference/image match basis and coverage; omission does not mean irrelevance. The application does not deterministically validate arbitrary explanatory prose, so interpretation remains visibly unverified.

## Diagnostics and performance

The authoritative synthetic journal contains exact arguments, original IDs, returned pages, `preliminary_selection` reasons, operation durations, computation cache diagnostics and `assistant_turn_metrics`. These exact journals may contain sensitive data in real use and are not default sanitized reports.

`scripts/diagnose_routing_retrieval.py` creates its own fixture, uses `ScriptedProvider`, runs the real supervised collaborative service, hashes the fixture before/after and reconstructs its journal twice. Its default `report.json` contains routing/service counts, argument names (not literal values), operation seconds, candidate/field counts, ranking scores without IDs, cache metrics, request/token accounting and total turn durations. The separate conversation file contains **synthetic** examples only. Scripted prose and token usage do not demonstrate live reasoning quality or real token efficiency.

No additional ranking inference, index migration, query timeout change or cache-authority change was made. Focused retrieval avoids unrelated broad sweeps, but an uncached execution-population build can still be expensive. The existing bounded search and presentation limits remain; continue or narrow a search rather than infer absence from a partial page.

## Remaining limitations

- No private-case transcript or database was inspected. Live discovery-versus-ranking omission, exact zero-match cause and dominant operation timings remain unconfirmed.
- Deterministic routing is deliberately conservative, not general natural-language understanding. Ambiguity still uses classification; unsupported objectives still require clarification.
- Registered PowerShell semantics are not a generic proof of execution for every scripting engine. Unmapped security products retain reference/telemetry qualifications.
- Bounded candidate services can omit relevant records before ranking. Ranking cannot recover records not returned; continuation and coverage remain essential.
- Material identifying fields may be absent from retained evidence or exceed field/byte budgets. Original pagination remains necessary for complete examination.
- Interpretation and suggested explanations remain unverified. Successful command effects and causality require supporting evidence, not a filename or citation.

## Validation results

Recorded development results (synthetic fixtures/mock providers only):

- Initial collection: 54 passed, 7 failed. Failures included blocked sandbox loopback access, a missing new filter registration and two field-selector test doubles. No security assertions were removed.
- Expanded routing collection: 98 passed, 4 failed in 299.01 seconds. The new boolean selector was incompatible with the closed argument validator; it now uses a closed string enum converted to the existing query flag. Redundant coverage metadata caused small-context admission failure; compact coverage restored admission without changing limits. Search-history rendering now uses a compact projection while retaining exact journal rows.
- Targeted corrections: **20 passed in 80.47 seconds**. Includes the four failures above. Two old single-query pagination expectations were updated for the explicit multi-service plan; the large-population test now additionally requires every one of 40 matches exactly once, no inference and exhausted continuation.
- Focused safety/provider/disclosure/replay collection: **132 passed in 148.76 seconds** (one warning).
- Final routing/continuity check: **24 passed in 74.93 seconds** (one warning), including multiple focused-question formulations, explicit repeated-search selection reset, and preservation of historical aliases.
- `locard.py --version`: **6.201**, using a disposable audit profile. All three documented PowerShell blocks passed syntax parsing.
- `git diff --check` passed. No full suite, real-provider request, private evidence access, evidence/configuration/permission change, commit or push.

Collections overlap; counts are not a unique-test total. Manual acceptance remains pending.

Retained diagnostic: `.local6201-final-diagnostic/report.json` and `synthetic-conversation.txt` (ignored scratch outputs). Twelve turns, three scripted requests total, zero failed operations, seven execution-population cache hits. Explicit searches and numbered deterministic selection used no inference. The fixture SHA-256 remained unchanged; the controlled worker exited; two independent provider-free reconstructions were equal.

| Synthetic turn | Model requests | Retrieval seconds | Scripted inference seconds | Whole turn seconds |
|---|---:|---:|---:|---:|
| Broad discovery | 2 | 0.632 | 0.305 | 1.894 |
| Focused suspicious execution | 1 | 0.713 | 0.119 | 1.658 |
| Explicit executable retrieval | 0 | 0.478 | 0 | 1.150 |
| Rephrased literal retrieval | 0 | 0.428 | 0 | 1.108 |

These are tiny-fixture development measurements, **not** a before/after benchmark of the private case or live inference. The largest individually timed operation in this run was an activity overview (~0.042 seconds). Exact operation timings, query shapes and cache metrics are retained to diagnose later real-case latency without guessing.

## Offline Windows acceptance

Run after the analyst has committed/pushed and the existing regular Python dependencies are available. The following block updates the clean `C:\tmp\locard` checkout, checks source version, retains failures, runs only synthetic/loopback regressions and creates a hash-verified report ZIP. It does not install dependencies, access private evidence or contact a model.

```powershell
Set-Location 'C:\tmp\locard'
$out = Join-Path $env:TEMP ('locard-6201-' + [Guid]::NewGuid().ToString('N'))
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
    if ($version.exitCode -ne 0 -or (Get-Content (Join-Path $out 'version.txt') -Raw) -notmatch '\b6\.201\b') { throw 'Expected source version 6.201.' }
    $results += Run-Check 'focused-tests' 'python' @('-m','pytest','tests/test_investigative_routing_retrieval.py','tests/test_collaborative_investigation.py','tests/test_assistant_mode.py','tests/test_assistant_intake.py','tests/test_assistant_continuity.py','tests/test_preliminary_investigation.py','tests/test_conversational_ai.py','tests/test_conversational_provider.py','tests/test_local_context.py','tests/test_local_parity_bootstrap.py','-q','--tb=short','-p','no:cacheprovider','--basetemp',(Join-Path $out 'test-temp'))
    $results += Run-Check 'synthetic-collaboration' 'python' @('scripts\diagnose_routing_retrieval.py','--output',(Join-Path $out 'synthetic'))
    foreach ($name in @('report.json','synthetic-conversation.txt')) {
        $report = Join-Path (Join-Path $out 'synthetic') $name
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

## Separate live collaborative acceptance

Only the analyst should run this against an existing authorized case; it can disclose evidence and incur provider charges. Preserve the current configured provider/model. No model/server configuration change is required.

```powershell
Set-Location 'C:\tmp\locard'
python locard.py --version
$casePath = Read-Host 'Existing case.db path'
$sourceId = Read-Host 'Approved source ID'
$start = Read-Host 'Inclusive approved ISO timestamp with UTC/offset'
$end = Read-Host 'Exclusive approved ISO timestamp with UTC/offset'
python locard.py --db $casePath investigation chat --mode assistant --source $sourceId --start $start --end $end
```

Review the actual displayed authorization, then try:

1. `What suspicious activity occurred during the authorized window?`
2. `Were there any suspicious PowerShell executions during the investigation window?`
3. `Find all recorded executions of powershell.exe.`
4. `Search for powershell.exe`
5. `Show recorded PowerShell executions`
6. `List downloads`
7. Select a real displayed E-reference; ask `Show the command line for E4` only if E4 exists. Inspect a returned MFT record and its original filename/path/timestamps.
8. `/more`, a displayed numbered action, `/details`, `/original`, `/context <your operational context>`, `/summary`, `/exit`.

Expect no inference for literal retrieval or numbered deterministic actions. A focused suspicious-execution question should retrieve its subject before interpretation, not repeat the broad family sweep. Check that returned blocks/script references are not described as successful execution. Retain coverage and timing diagnostics, not just the final prose.

The completed session directory is printed on exit. Copy it privately for review. Provider-free reconstruction (new output directory, no authorization resume):

```powershell
$transcript = Read-Host 'Readable completed conversation session directory'
$replay = Join-Path $env:TEMP ('locard-replay-' + [Guid]::NewGuid().ToString('N'))
python scripts/diagnose_investigative_memory.py --reconstruct $transcript --output $replay
```
