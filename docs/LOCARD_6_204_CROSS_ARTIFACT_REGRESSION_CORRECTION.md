# Locard 6.204 — Cross-Artifact Retrieval Regression Correction

## Scope and baseline

Inspected 2026-12-08 from clean committed 6.203, `fc2b256bc274d021155a925cd3d3e50449e7da01`. Source version is now 6.204 in `pyproject.toml`. No retrieval implementation, provider setting, model configuration, resource limit, schema or evidence authorization was changed. No private evidence or paid inference was accessed. Changes remain uncommitted.

## Confirmed cause

The original single test reproduced the reported failure: first-page families were EVTX and MFT, with Browser missing. This is a **first-page test expectation defect**, not a missing record in the complete retrieval population.

| Investigation question | Source and synthetic execution evidence |
|---|---|
| Does the Browser record exist? | `scripts/diagnose_collaborative.py:fixture` inserts a Browser download, original target path, timestamp, source assignment and browser occurrence/context. It verifies foreign keys before commit. |
| Was Browser searched with valid arguments? | Recorded `tool_attempt` / `tool_result`: `search_evidence`, Browser, `object_basename=parcel.exe`, authorized source, limit 3. It returns exactly the fixture Browser EID. EVTX separately uses `evtx_text`; the MFT query uses `object_basename`. |
| Did it enter the candidate population? | `preliminary.prepare/discover` and the recorded `preliminary_selection` include all four matching EIDs: two EVTX, one MFT, one Browser. |
| Was it selected and hydrated? | Yes. All four `preliminary_original` operations succeed. This legacy structured test uses ranked intake, not the new listing adapter. `assistant_objectives.rank_candidates` places the Browser record fourth: security signal, command/features and substantive fields determine priority, with EID only breaking ties. |
| Why was it not initially displayed? | `preliminary.prepare` bounds the briefing to `min(16000, request_bytes // 3)`. After metadata compaction, `reduce_briefing` removes the last complete original page until the briefing fits, retaining it in the journal/worker results. Browser was the last page here. No page/resource limit was changed. |
| Is continuation complete? | `assistant_search.begin` obtains all scoped action EIDs from the journal-owned workspace, subtracts displayed EIDs, and retains the remainder as pending. `continuation` hydrates pending originals and records seen EIDs. Browser appears on the next page with its download-target original field and match provenance. |
| Does ordering matter? | First-page composition depends on route, ranking, stable EID ordering, and serialized size. This reproduced ranked case has distinct scores, so it is not an EID tie or random identity accident. The natural file-listing route sorts by EID and puts Browser first; it instead defers MFT. Neither route promises one record per family on page one. |

Observed page traces from the corrected independent test:

| Route | First page | Continuation | Final population |
|---|---|---|---|
| Existing structured ranked intake | EVTX, EVTX, MFT | Browser | Exact four expected EIDs, no duplicates |
| Explicit natural-language file listing | Browser, EVTX, EVTX | MFT | Same exact four EIDs, no duplicates |

Systematic listing remains distinct from relevance ranking. No artifact quotas, larger pages, or increased context capacity were introduced. The family-completeness assertion applies to all available pages within the supported search coverage, not to a single bounded display.

## Exact correction

`tests/test_collaborative_investigation.py:test_filename_discovery_explicit_across_families` now exercises both existing structured intake and explicit natural file intake. It asserts their ranked/listing modes, consumes bounded continuation with a finite termination guard, and requires:

- Exact equality with the four expected fixture EIDs, including both EVTX references, Browser and MFT.
- No duplicate EIDs and all three expected families across the complete listing.
- The original Browser download-target path and available match provenance.
- Zero model requests, valid family-specific search arguments and no tool failures.

This strengthens the population check rather than dropping the Browser assertion. It no longer assumes that all families must fit on the first page. Existing security and canonical validation assertions remain intact. The version bump, this note and its `.gitignore` documentation exception are the only other changes. No application source correction was necessary.

## Validation

| Check | Result |
|---|---|
| Original failing test, independently reproduced | Failed as reported: Browser missing from first-page family set (2.69 s). Pytest emitted cache-write warnings in this reproduction; subsequent runs disabled its cache plugin. |
| Corrected all-pages regression, independent | **1 passed in 4.02 s**. Both ranked and listing routes return the exact expected population, without duplicate observations. |
| Complete requested 12-file acceptance collection | **209 passed in 368.41 s (6 min 8 s)**. No failures or warnings reported in this run. This was the requested focused acceptance collection, not the full repository suite. |
| Standalone `diagnose_question_acquisition.py` | Exit 0; **all eight invariants passed**, 17 turns, 58 successful operations, 2 cache reuses, exactly one deliberate `TOOL_REJECTED`. Report identifies version 6.204. |
| Version / diff / acceptance script | `pyproject.toml` confirms **6.204**; `git diff --check` passes; the PowerShell block parses successfully. It was not executed against the separate acceptance checkout. |

Development outputs are retained locally in `.local6204-acceptance.log`, `.local6204-diagnostic.log`, and `.local6204-diagnostic/report.json` (ignored scratch artifacts). No full suite, live provider call, private-case access, commit or push was performed.

The retained synthetic diagnostic checks unchanged evidence hash, equal independent replays, worker exit, automatic filesystem acquisition, distinct timestamp meanings, complete listing, matching Prefetch references and failure/absence separation. Its deliberately invalid EVTX basename query must still produce exactly one `TOOL_REJECTED`; it is not an application failure.

## Remaining limitations

First-page family diversity is not guaranteed. A bounded search with exhausted continuation does not prove absence outside its recorded source/time/candidate coverage. No live-case or live-model quality assessment was performed. The fixture proves these populations and original pointers, not arbitrary forensic causation. Provider settings, page limits and canonical validators are unchanged.

## Complete offline PowerShell acceptance

After committing/pushing manually, run this in the separate `C:\tmp\locard` checkout using its existing regular Python environment and installed test dependencies. It preserves outputs on failures and verifies each archived file's size and SHA-256. Tests use synthetic data and local mock providers only. Scratch cases/journals remain in the output directory; the ZIP contains top-level logs, results and the sanitized synthetic report/conversation.

```powershell
Set-Location 'C:\tmp\locard'
$out = Join-Path $env:TEMP ('locard-6204-' + [Guid]::NewGuid().ToString('N'))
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
    if ($version.exitCode -ne 0 -or (Get-Content (Join-Path $out 'version.txt') -Raw) -notmatch '\b6\.204\b') { throw 'Expected source version 6.204.' }
    $results += Run-Check 'focused-tests' 'python' @('-m','pytest','tests/test_question_acquisition.py','tests/test_conversational_continuity.py','tests/test_investigative_routing_retrieval.py','tests/test_collaborative_investigation.py','tests/test_assistant_mode.py','tests/test_assistant_intake.py','tests/test_assistant_continuity.py','tests/test_preliminary_investigation.py','tests/test_conversational_ai.py','tests/test_conversational_provider.py','tests/test_local_context.py','tests/test_local_parity_bootstrap.py','-q','--tb=short','-p','no:cacheprovider','--basetemp',(Join-Path $out 'test-temp'))
    $results += Run-Check 'synthetic-collaboration' 'python' @('scripts\diagnose_question_acquisition.py','--output',(Join-Path $out 'synthetic'))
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

Review `results.json`, test output and the synthetic report before acceptance. The block intentionally does not commit, push, install dependencies or initiate a live investigation.
