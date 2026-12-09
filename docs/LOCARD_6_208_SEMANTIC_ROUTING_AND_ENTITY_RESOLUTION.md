# Locard 6.208 — Semantic Routing and Historical Entity Resolution

## Scope and confirmed causes

Implemented against committed 6.207 (`68edd35`); working-tree version **6.208** is owned by `pyproject.toml`. This change uses the existing human-led assistant, classifier, scoped services, pinned read view, original-field cache and journal/workspace. It adds no investigation engine, model configuration, embeddings, schema migration or archive parser.

| Source-confirmed defect | Correction |
|---|---|
| `assistant_intake.extract` recognized quoted paths/executables but not general quoted filenames; an unclaimed quote could subsequently yield only its final token. | Claim the whole quoted span first. Supported general filenames include spaces, multiple dots and Unicode; full Windows paths retain punctuation. Unsupported quoted forms stay one unsupported literal rather than a substituted tail. Intake omissions caused by the existing size/count bounds stop implicit routing rather than substituting history. |
| `assistant_files.plan` admitted broad questions based on recognizable file/creation words and could obtain the subject from the selected record before classification. | Require the finite deterministic service to account for the entire request. Unknown operations/modifiers go to the existing classifier. Literal contents are masked before deciding constraints: a filename containing “Browser” is not a Browser-only instruction. |
| `assistant_history.resolve` could treat a rich historical question as a shortcut to inspecting one observation. | Keep established explicit inspection shortcuts; rich question forms pass to semantic classification. |
| `assistant_routing.classify` offered current/prior analyst literals and selected/current-result EIDs, not a compact set of earlier original file identities. | Supply bounded original descriptors with request-local H references and stable original EIDs/E aliases. The selected record is context, not the only subject. |
| A single-reference intent could not directly supply two distinct historical originals for relationship interpretation. | The versioned proposal supports up to four known E references for the existing original-evidence interpretation service. Identities are never merged. |

These code paths explain the reported failure mechanisms. No private live transcript or case was inspected here. Actual model choice and interpretation quality remain unverified until analyst acceptance; mock inference proves application plumbing, not model intelligence.

## Routing and original entity contracts

`assistant_intake.CLASSIFY` now requests `assistant-intent-v5`: the existing fields plus `historical_ids`, `evidence_refs` and `families`. Historical v1–v4 proposals remain readable. `assistant_entities.resolve` validates exact structure, unique/bounded references, known IDs, service compatibility, explicit current literals and authorized artifact restrictions. Unknown/ambiguous references fail without an invented search. The model never supplies arbitrary filters or new authority.

- Explicit application commands, numbered selections, supported literal searches and existing exact calculations retain their direct routes.
- The file shortcut accepts only its bounded retrieval/calculation vocabulary after masking literals. This is a conservative admission boundary, not natural-language interpretation. Unrecognized wording uses the one existing classifier. Compound creation/modification is not silently reduced to one timestamp objective.
- `assistant_objectives.route` retains its existing conservative executable-objective and unknown-modifier checks. No per-phrase archive/open/extract exception list was added.
- `assistant_entities.historical` reads indexed retained originals from the selected record and latest 32 known records. It considers at most 12 identity descriptors per record, then emits at most 16 descriptors / 8,192 descriptor bytes. Values are intact scalars, at most 512 UTF-8 bytes, from registered identity pointers. It does not mine model summaries or analyst hypotheses.
- Full recorded paths are considered before alternate basenames for the same record; records are interleaved before second descriptors. EIDs remain distinct even for identical paths. This reduces redundant descriptors displacing earlier entities, without artifact-family quotas. It is bounded history, not exhaustive relevance or a guarantee that an older entity will fit.
- `assistant-routing-entities-v1` binds descriptors to the read view and exact retained origin. At `provider_attempt`, `workspace._project` uses `assistant_entities.record_exposure` to validate and count the exact original fields as possibly exposed. Prepared routing context alone is not a dispatch. Existing byte admission, provider attempt journaling, provider selection and authorization still govern transmission. Forged EIDs, values, fields, origins or epochs fail closed.
- Before using a historical subject, `assistant_entities.execute` calls the existing `assistant_temporal.original` cache/hydration path and checks the exact original pointer/value. A historical descriptor does not become independent evidence authority.

Prior analyst candidates, model statements, current literals and retained originals retain their separate origins. A model may misresolve an ambiguous ordinary-language referent; it is instructed to clarify, and exact validation cannot prove semantic intent. The analyst-visible subject and original identity make that decision reviewable.

## Registered operations and limits

`file_references` and `file_interaction` are declared assistant services, not model tools or autonomous plans. Both reuse `assistant_files.execute`, `preliminary.prepare`, existing bounded per-family filters, original hydration and `assistant_search` continuation. Explicit current paths remain exact queries. A retained historical path is searched by basename as a clearly qualified candidate lookup; the full original path is preserved and displayed separately. Basename matches do not establish file identity.

Interaction can retrieve filesystem observations, browser target paths, Prefetch referenced files and applicable EVTX/Defender textual references through those existing services. Relevant stored shortcut/reference fields can be inspected where already exposed; no LNK content or ZIP extraction parser was added. A reference is not evidence that an archive was opened/extracted, that a referenced file executed, or that a process created a file.

Optional interaction interpretation receives the newly hydrated originals, historical subject, selected original when available, coverage, omissions and limitations through the existing compact original-disclosure path. Two-to-four-original relationship assessment rehydrates each selected original and supplies them separately to `assistant_collaboration.explain`; it does not perform a new population search. Missing original support is not replaced. Model explanations remain unverified; citations and temporal proximity do not establish causality or successful execution.

Selection is preserved while the new reference population is independently paginated. `/more` continues that population with existing unique-EID accounting and provenance. Supported empty searches, failures, incomplete coverage and unavailable capabilities remain distinct. Initial answers remain selective; bounded history and answer pages are not the whole investigation.

## Diagnostics and changed files

Existing `assistant_turn_metrics` now also records explicit candidate count/types, preserved quoted spans, historical candidates considered, historical subject resolution, multiple-entity count and selected-record role. Existing routing origin, service, operation/hydration counts, request/token usage, coverage, continuation and durations remain recorded. Exact descriptors live only inside the authorized private journal; the published examples use synthetic values.

Production files under `forensic_assistant/conversational_ai/`: `assistant.py`, `assistant_files.py`, `assistant_history.py`, `assistant_intake.py`, `assistant_routing.py`, new `assistant_entities.py`, `assistant_presentation.py`, `assistant_io.py`, `workspace.py`. Also changed: version, ignore exceptions, `scripts/diagnose_question_acquisition.py`; added `scripts/diagnose_historical_entities.py`, `tests/test_semantic_entities.py`, and this document. No evidence database schema or forensic values were changed.

## Validation

- Requested existing **244-test acceptance collection plus 26 new tests: 270 passed in 561.37 seconds (9 min 21 s)**. Log: `.local6208-acceptance-final.log`.
- Final intake boundary slice: **26 passed, 1 end-to-end test deselected in 4.98 seconds**. This includes one additional integration test added after the 270-test collection started: an oversized quoted entity must not fall back to historical context or dispatch inference/search. These counts overlap; the final tree has 27 new tests, and the documented acceptance command therefore collects 271 tests. Log: `.local6208-intake-final.log`.
- Corrected acquisition/continuity/entity regression slice: **60 passed in 361.56 seconds**. Existing assertions were preserved. Log: `.local6208-corrections.log`.
- Standalone retained diagnostic: **57/57 invariants**, exit 0. Report: `.local6208-diagnostic-final/report.json`; new conversation/metrics: its `historical-entities/` directory. The expanded diagnostic also executes inside the passing acceptance collection.
- Isolated-profile source launcher: **Locard 6.208**. `git diff --check`: passed. Both documented PowerShell blocks parse successfully; the manual pull/archive/live blocks were not executed during development.

Earlier development runs exposed an over-restrictive shortcut guard and historical inspection regressions, which were corrected without weakening the original assertions. The scripted multi-original fixture initially selected a same-path MFT candidate rather than the intended Browser original; its model stub now explicitly chooses the Browser observation while retaining independent identities. Restricted-sandbox loopback mock-provider calls reported network errors; the final collection ran with local mock networking permitted, and all transport tests passed. No real provider was contacted. The final tiny intake safeguard is separately covered by the passing boundary slice above.

The synthetic archive interaction uses two model requests (classification and interpretation); the exact quoted reference search and all continuation pages use zero inference. Two-original interpretation uses classification plus interpretation and reuses validated cached originals without a new population search. These are mocked execution measurements, not model-quality claims.

The added synthetic workflow follows a security event to script metadata, then preceding independent ZIP and executable downloads while keeping the script selected. Two differently worded interaction questions choose the original archive, execute real registered reference queries and receive qualified interpretation. A quoted multiword/multiple-dot basename searches with zero inference; continuation reaches seven MFT candidates plus Browser, Prefetch and EVTX references without duplicate EIDs, preserving original matching-field provenance. A subsequent relationship request supplies the archive and script originals, followed by summary. The diagnostic verifies unchanged evidence SHA-256, two equal provider-free reconstructions and worker exit.

Unit coverage includes Unicode names, multiple supported extensions, Windows paths with spaces/punctuation, unsupported quoted forms, quoted artifact keywords, rich-question bypass of the file shortcut, forged/duplicate references, explicit literal/family preservation and invalid routing disclosure origins. The scripted legacy diagnostic now supplies `unsupported_files` when asked which process created a file: the question reaches classification instead of a keyword shortcut. Its unsupported-capability assertion was retained.

No full repository suite, live provider request, private evidence access, commit or push was performed. Natural-language ambiguity, model interpretation quality, real-case performance and extensive history beyond the candidate bound remain manual acceptance concerns.

## Offline Windows acceptance

After your manual commit/push, run this complete block in the clean separate checkout using its existing regular Python environment. It preserves failures and verifies ZIP entry sizes and SHA-256. It does not use private cases or live providers. Full synthetic journals remain in the printed scratch directory outside the compact report ZIP.

```powershell
Set-Location 'C:\tmp\locard'
$out = Join-Path $env:TEMP ('locard-6208-' + [Guid]::NewGuid().ToString('N'))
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
    if ($version.exitCode -ne 0 -or (Get-Content (Join-Path $out 'version.txt') -Raw) -notmatch '\b6\.208\b') { throw 'Expected source version 6.208.' }
    $results += Run-Check 'focused-tests' 'python' @('-m','pytest','tests/test_question_acquisition.py','tests/test_conversational_continuity.py','tests/test_investigative_routing_retrieval.py','tests/test_collaborative_investigation.py','tests/test_assistant_mode.py','tests/test_assistant_intake.py','tests/test_assistant_continuity.py','tests/test_preliminary_investigation.py','tests/test_conversational_ai.py','tests/test_conversational_provider.py','tests/test_local_context.py','tests/test_local_parity_bootstrap.py','tests/test_temporal_objectives.py','tests/test_semantic_temporal_retrieval.py','tests/test_semantic_entities.py','-q','--tb=short','-p','no:cacheprovider','--basetemp',(Join-Path $out 'test-temp'))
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
    foreach ($name in @('metrics.json','conversation.txt')) {
        $report = Join-Path (Join-Path $out 'synthetic\historical-entities') $name
        if (Test-Path -LiteralPath $report) { Copy-Item -LiteralPath $report -Destination (Join-Path $out ('entities-' + $name)) }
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

After reviewing the offline report, launch the separate checkout and explicitly approve the intended provider, sources, interval and disclosure. Only the analyst runs real-case/provider acceptance:

```powershell
Set-Location 'C:\tmp\locard'
python locard.py --version
$casePath = Read-Host 'Case database path'
$sourceId = Read-Host 'Approved source ID'
$start = Read-Host 'Approved UTC start (ISO 8601)'
$end = Read-Host 'Approved UTC end (ISO 8601)'
python locard.py --db $casePath investigation chat --mode assistant --source $sourceId --start $start --end $end
```

Expect version 6.208. In the assistant, select a relevant security observation and ask when its referenced script was created. Then ask:

1. `Were any files downloaded during the five minutes before the script was created?`
2. `Is there any evidence that the downloaded ZIP file was opened or extracted, or that any files appeared as a result?`
3. `Was the earlier downloaded archive used in the same sequence as the script?`
4. `Find all recorded references to "<complete actual filename>".` Replace the placeholder inside the quotes; do not shorten the filename.
5. `/more` (or the displayed continuation action), until the requested bounded population is examined.
6. `Relate the earlier archive download and the script creation without assuming causality.`
7. `Summarize our findings` and `/details` where available.

Confirm the displayed interaction subject is the intended archive rather than the selected script; clarify if more than one archive fits. Review exact original references, matching fields, per-family failures/coverage and limitations. An incomplete search is not an absence finding. Confirm the direct quoted search reports zero inference and the full literal. Relationship prose must not convert references into opening, extraction, process-to-file attribution or successful execution. Preserve the authorized private journal for diagnosis; do not publish its real evidence values with the synthetic report.
