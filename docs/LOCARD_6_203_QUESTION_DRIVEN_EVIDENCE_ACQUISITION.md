# Locard 6.203 - Question-Driven Evidence Acquisition

Implementation reviewed 2026-12-07; final focused checks 2026-12-08. Starting revision `04ead80` (6.202), clean working tree. `pyproject.toml` is the application version authority, incremented to 6.203. Work is uncommitted. No private case, live provider, model configuration, GPU settings or provider deadline was accessed/changed.

## Confirmed diagnosis and uncertainty

| Production path | Source-confirmed issue | Correction |
|---|---|---|
| `assistant_intake.extract` | Filename regex rejected sentence-final punctuation; filenames with several common extensions were not candidates. Full paths mapped ambiguously outside process questions. | Recognize supported file literals and slash forms; route explicit filesystem/path questions deterministically. Paths containing spaces must be quoted in analyst questions. |
| `resolve_v2`, `assistant_routing.compatible` | The classifier can propose continuation with no entities. A missing literal candidate and an active executable cursor can therefore leave the old search in control. No general artifact-constraint check existed. | File-question recognition precedes classification; mismatched classifier continuation/artifact proposals are rejected before dispatch. |
| `Assistant.execute` | Generic basename expansion used `object_basename` for all authorized families, including EVTX. | EVTX uses its registered explicit `evtx_text` service; the new file acquisition path constructs valid family-specific arguments. Canonical worker validation is unchanged. |
| `retrieval.object_discovery.search` | EVTX is explicitly unsupported by basename discovery. A synthetic EVTX basename call fails with `Invalid object discovery scope`, converted by the supervised worker to `TOOL_REJECTED`. | Keep rejection. Fix the caller, not validation. |
| `assistant_history.resolve` / selected-record follow-up | A selected event determined inspection, even when the objective needed another artifact family. | Resolve the related original subject separately from its objective and required evidence. |
| `Tools.execute` / `semantic_page` | Search `discovery_objects` and EVTX `content_matches` were not carried into subsequent original-field selection. Unrelated fields could displace the actual matched reference. | Retain bounded worker-local selection hints from successful scoped searches, prioritize the original matching fields, and emit match-basis metadata with explicit availability. |

The exact live **P304** rejection is **not proven**: its private journal was not read. The invalid EVTX/basename combination is a reproduced source defect that can produce this category; it is not asserted to be the only possible cause. Missing live MFT records, eligibility, data coverage and performance require the analyst's live acceptance. No absence finding was inferred.

## Subject, objective and scope

`assistant_files.plan` is a bounded descriptor over the existing Assistant service, not another engine or model planner. Its `assistant-file-question-v1` descriptor retains objective, subject/type/resolution source, original parent reference where applicable, explicit artifact constraint, approved source/time/family scope, listing/continuation coverage, interpretation requirement and new-search identity. The current question remains in the ordinary question/intake journal events.

Deterministic recognition supports explicit filenames, quoted full paths, file existence/creation/modification, filesystem metadata and browser-file questions. Technical tokens come from current investigator literals or intact retained original values. Historical AI prose is not a subject source. `related` distinguishes executable and script extensions and retains the original EID/field. Multiple possible entities produce clarification; they are not silently merged. A selected original can be deepened once if its retained fields do not yet identify the file. Command content is tokenized, never evaluated or executed.

A creation/existence objective targets MFT. Download questions target browser evidence. Generic file-reference searches use approved families only. Unsupported process-to-file causal attribution returns an explicit limitation. Multiple explicit families, ambiguous paths, multiple subjects and unsupported time/exclusion refinements require clarification instead of silently dropping constraints. Complex unrecognized language still uses the existing classifier; no additional classifier or corrective model call is introduced.

## Acquisition, listing and reuse

`assistant_files.execute` invokes `preliminary.prepare(..., listing=True)` and the existing read-only worker. It does not run a model-directed tool loop. Listed candidates use stable evidence-ID ordering rather than suspiciousness ranking. Existing page sizes, worker bounds, field limits and context admission remain unchanged. `assistant_search.begin/continuation` preserve pending candidates and cursors, skip already displayed IDs and retain historical aliases. Explicit new searches replace the active cursor; `/more` continues only that search.

Repeated exact searches can reuse `investigative_state.retained_result`: journal hash, exact arguments, scope and pinned view are validated. If a later different search changed a record's worker-local matching hints, acquisition performs a fresh search instead. Original hydration remains current-view worker access; a cached historical AI answer never substitutes for original fields. Totals are explicitly unknown unless already available; no extra full-count query is introduced.

For file existence/creation, the assistant obtains substantive original MFT fields automatically. When the subject came from a security event, that original is included separately as historical context, not reported as a new filesystem result. Each eligible creation clock is compared with the recorded event time using the existing `assistant_collaboration.elapsed` service. SI/FN meanings, precision and uncertainty remain distinct. A missing/ambiguous clock produces no invented arithmetic. The deterministic answer need not spend an inference request; interpretations use the existing no-tool request path when needed.

## Matching semantics and provenance

| Search | Registered behavior and qualification |
|---|---|
| Filename/basename | Exact case-normalized indexed object candidate matching for supported object families. Multiple paths with the same basename remain separate records. Not unique file identity. |
| Full path | Existing `path` normalization and source-volume rules. No new path canonicalizer, suffix match or filesystem probing. Partial/reconstructed paths retain their status; no claim of identical historical contents. |
| EVTX textual reference | Explicit bounded, case-sensitive `evtx_text`; preserve normalized/original EventData match pointers. A textual reference is not an MFT file observation. |
| Prefetch reference | Preserve the indexed original object's slot/role and exact reference field before unrelated paths. A referenced file is not proof that the file itself executed. |
| Browser target | Matching recorded download object/path, followed by original browser metadata. Not evidence of subsequent successful execution. |
| Defender text | Existing registered text filter; when its precise original match field is unavailable, explicitly report that limitation instead of inventing a pointer. |

`Tools` retains only bounded selection hints, not a second evidence store. Match values come from successful authorized queries and original object rows/content matches. Hints prioritize canonical original pointers; they do not authorize retrieval or verification. Complete EventData triples remain atomic. Match metadata names its category, role/slot, pointers and whether those original values survived bounded hydration without truncation/redaction. If an original falls outside existing 100-object/reference or 10,000-leaf bounds, matching-field availability is false. No bound is raised.

MFT display includes identifying path/name, reconstruction status, size/allocation metadata and distinct timestamp observations when available within the existing page. Match/clock metadata never rewrites authoritative values. Technical `/details` and `/original` remain available.

## Failure and interaction semantics

Rejected/failed searches remain separate from empty completed results, unknown/unavailable family status and unperformed searches. The default output reports `TOOL_REJECTED` without sensitive arguments; exact arguments and worker diagnostics remain in the private journal. Historical context is separately labeled and cannot make a failed search look successful. Source/time checks, authorization expiry, read-view binding, cancellation, resource admission, exposure tracking and replay remain in the existing services.

An identical pending context question (case/whitespace/punctuation normalized) is not repeatedly displayed. It remains in conversational state; retrieval is never blocked awaiting an answer. Different questions remain eligible. This is conservative duplicate suppression, not a claim of semantic equivalence for paraphrases.

After a selected script-bearing record, the existing numbered menu can offer filesystem investigation of its referenced script. Numbered selection needs no classifier. The command-line action is not immediately repeated after displaying the command. File listings identify unknown totals and preserve continuation independently from selected history. Source values and saved provider responses are not changed to improve formatting.

## Validation and diagnostics

The retained `scripts/diagnose_question_acquisition.py` uses a disposable synthetic case and scripted provider only. It includes a security block, seven MFT records sharing a basename with different paths, two creation clocks, ordinary processes, a matching Prefetch reference alongside unrelated references, browser metadata and an unsupported causal question. It exercises historical subject -> automatic filesystem acquisition -> deterministic time comparison -> unrelated executable search -> explicit file listing -> continuation -> generic filename/PF/browser discovery -> exact path -> cache reuse -> summary.

It also deliberately submits one invalid EVTX basename operation to the real synthetic worker. Exactly one `TOOL_REJECTED` is expected in this diagnostic; valid planned file searches must not fail. The report verifies original-case SHA-256, worker exit, two equal reconstructions and no duplicate/omitted fixture records across listing pages. Scripted response checks establish application plumbing, not live model quality.

Per-turn metrics include objective, resolution source, explicit artifact constraint, routing, search status, old/new records, original fields/omissions, derived comparisons, requests, reported tokens/bytes and durations. The private plan and service events retain exact subjects/arguments; the diagnostic report includes argument names, categories/counts and sanitized failure codes, not those values. Cache reuse is separately recorded.

Recorded focused results (overlapping subsets; do not add these into a unique-test total):

| Run | Result |
|---|---|
| Acquisition, collaboration, intake and continuity (`test_question_acquisition`, `test_collaborative_investigation`, `test_assistant_intake`, `test_assistant_continuity`) | 53 passed, 1 warning, 173.82 s |
| Expanded safety subset (`test_question_acquisition`, `test_assistant_mode`, `test_preliminary_investigation`, `test_conversational_ai`, `test_conversational_provider`, `test_local_context`, `test_local_parity_bootstrap`) | Initially 131 passed, 2 failed, 2 warnings. Both failures were optional match hints missing from synthetic `Tools.__new__` instances. Production projection now handles absent hints; assertions were preserved. Recorded duration 25,652.75 s spans the interrupted/overnight work and is not a useful performance benchmark. |
| Final acquisition, preliminary projection, conversational continuity and routing (`test_question_acquisition`, `test_preliminary_investigation`, `test_conversational_continuity`, `test_investigative_routing_retrieval`) | **72 passed, 1 warning, 117.90 s**, including both prior failures |
| Synthetic end-to-end diagnostic in the final subset | 17 turns, 58 successful tool operations, 2 cache reuses; all eight invariants passed. Exactly one intentional invalid-search rejection. Independent reconstructions equal; fixture evidence hash unchanged; worker exited. |
| Source version / whitespace / acceptance scripts | `6.203`; `git diff --check` clean; three PowerShell blocks parsed without errors. Blocks were not executed against the acceptance checkout. |

Sandboxed final attempts that produced no test output were stopped; the completed focused run used permitted supervised synthetic workers. No live provider requests, private-case checks, full suite, commit or push were performed. The only existing test expectation changed was the cross-family filename test: it now requires valid explicit EVTX text arguments and asserts no tool failure, rather than expecting an unsupported EVTX basename query.

Changed production files: `assistant_files.py` (new bounded acquisition adapter), `assistant.py`, `assistant_intake.py`, `assistant_routing.py`, `assistant_search.py`, `assistant_collaboration.py`, `assistant_objectives.py`, `assistant_presentation.py`, `preliminary.py`, and `tools.py`, all under `forensic_assistant/conversational_ai/`. Supporting changes: `pyproject.toml`, `.gitignore`, `tests/test_question_acquisition.py`, `tests/test_collaborative_investigation.py`, the retained diagnostic script and this document. No schema, provider implementation or authorization contract was changed.

## Offline Windows acceptance



Run after the analyst has committed/pushed and the existing regular Python dependencies are available. The following block updates the clean `C:\tmp\locard` checkout, checks source version, retains failures, runs only synthetic/loopback regressions and creates a hash-verified report ZIP. It does not install dependencies, access private evidence or contact a model.

```powershell
Set-Location 'C:\tmp\locard'
$out = Join-Path $env:TEMP ('locard-6203-' + [Guid]::NewGuid().ToString('N'))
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
    if ($version.exitCode -ne 0 -or (Get-Content (Join-Path $out 'version.txt') -Raw) -notmatch '\b6\.203\b') { throw 'Expected source version 6.203.' }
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



## Separate live collaborative acceptance (analyst only)

Live use can disclose evidence and incur provider charges. Preserve the installed provider/model and resource settings. Review case/source/time/disclosure authorization before approving; development used only synthetic fixtures.

```powershell
Set-Location 'C:\tmp\locard'
python locard.py --version
$casePath = Read-Host 'Existing case.db path'
$sourceId = Read-Host 'Approved source ID'
$start = Read-Host 'Inclusive approved ISO timestamp with UTC/offset'
$end = Read-Host 'Exclusive approved ISO timestamp with UTC/offset'
python locard.py --db $casePath investigation chat --mode assistant --source $sourceId --start $start --end $end
```

Use actual filenames and paths from the authorized case in the following sequence; placeholders are not literal commands:

1. Ask what suspicious activity occurred during the approved window. Select an actual script-bearing original observation using its displayed action.
2. Ask `When was the script created?` Expect automatic MFT acquisition, or an explicit subject/scope clarification. The earlier event must be labeled as context, not a new filesystem result. Compare SI/FN timestamps separately; a match does not prove execution or causation.
3. Ask `Find all recorded executions of powershell.exe.` Then `Find all filesystem records for <actual filename>.` The second request must start a file search, not continue the executable population. Both explicit listings should use zero inference requests.
4. Use `/more` while continuation is available. Check stable identities, no repeated displayed records, and explicit unknown totals or incomplete coverage.
5. Ask `Search for <actual filename>` across approved families, then `Find prefetch records for <actual filename>`. Verify that the matching reference is visible and not equated with the executed image.
6. Ask `Show filesystem metadata for "<actual full path>"`. Compare its scope with the basename search. Repeat the exact request and inspect retained-result reuse in diagnostics; original hydration remains verified.
7. Ask `Which process created the file?` Expect an unsupported-attribution limitation, not invented causality.
8. Provide truthful operational context. Check that an identical pending context question is not redisplayed and ordinary retrieval still proceeds.
9. Use `/summary`, `/details`, `/status`, then `/exit`. If cancelling an active turn, verify return to the shell and the recorded worker/cleanup state.

There is no guarantee that a private case contains these records. Empty results must retain scope and coverage qualifications. Mocked interpretations do not establish real-model reasoning quality.

The session directory is printed on exit. Keep it private. Provider-free reconstruction into a fresh directory:

```powershell
$transcript = Read-Host 'Readable completed conversation session directory'
$replay = Join-Path $env:TEMP ('locard-6203-replay-' + [Guid]::NewGuid().ToString('N'))
python scripts/diagnose_investigative_memory.py --reconstruct $transcript --output $replay
```

## Remaining limitations

- Subject resolution is conservative and anchored to the selected original or explicit literal, not a scan of all historical AI text. Multiple file candidates require clarification. Supported extensions and command token extraction are bounded, not a complete shell-language parser.
- More complex natural-language objectives can still need narrowing. Multiple explicit artifact constraints and unsupported temporal/exclusion refinements are not silently approximated.
- Original pages, matching metadata and initial result selection remain bounded; continuation and ordinary original-field inspection remain necessary. No full-case completeness claim or historical absence finding is generated.
- Context-question deduplication recognizes normalized identical wording, not arbitrary semantic paraphrases.
- Private-case P304 cause, real-case coverage and live interpretation quality remain unverified. No private evidence, provider settings, timeout settings or source data were changed.
- A prior version check emitted an existing audit-degraded warning in this development environment. This task neither changed nor repaired audit configuration; investigate separately if it appears in the acceptance checkout.
