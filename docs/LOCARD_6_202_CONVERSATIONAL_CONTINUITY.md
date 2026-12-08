# Locard 6.202 - Conversational Continuity and Evidence-Driven Investigation

Implementation and synthetic validation, 2026-12-07. Starting revision: `343fe87` (6.201). Application version remains sourced solely from `pyproject.toml`, now 6.202. No provider calls or private case access were used; no commit or push was performed.

## Diagnosis

| Finding | Evidence and status |
|---|---|
| Historical originals existed but collaborative reasoning could not use them selectively | Confirmed in `assistant_collaboration.explain` and `assistant_io.infer`: collaborative requests received current pages, not prior relevant originals. `workspace` already retained fields, aliases, actions, findings and disclosure history. |
| Natural historical references could fall through to generic classification/summary | Confirmed in `assistant_routing.classify`: references were restricted to the active population and selected record, despite other records remaining in the workspace. |
| Initial security details were incomplete | Confirmed in `Tools.semantic_page`: a 12-field briefing and priorities that did not recognize spaced Target Commandline / Detection User / rule labels. Complete original pagination already existed. |
| Relevant earlier blocks could lose to field-rich current results | Selection previously lacked registered security/command features for semantic original pages. New and retained candidates now use the same stable selection policy. |
| The real case lacked eligible process/script events | **Unconfirmed.** Neither the private case nor its live transcript was inspected. Bounded search and differing semantics can explain missing results; absence is not established. |
| The 69.7-second operation / 125-second discovery | User-reported, not reproduced or attributed to a new cause here. Tiny synthetic timings are not a real-case performance benchmark. |
| Extra blank analyst prompt | Not reproduced. `conversational_ai.cli._run` reads once after normal answers; empty input deliberately reprompts. No CLI/input-loop change was made. |

## Implementation and reused infrastructure

No new store, schema, embedding service, agent, investigation engine or provider abstraction was introduced.

* `assistant_history`: selective SQL over existing `evidence`, `retained_values`, `assistant_findings`, `action_evidence` and `assistant_summary_notes`. Memory selects references; it never authorizes access or independently verifies a statement. Session/read-view binding is checked before lookup.
* `Assistant.ask`: resolve a historical action request before generic classification, while preserving existing exact registered commands and excluding conjunctions such as "evidence that this process ...". Analyst assertions such as "That command was not approved" still use context routing. New explicit literal searches keep the zero-inference route.
* `preliminary.prepare`: on reasoning-oriented focused searches, rehydrate up to four matching retained originals through the existing worker and combine them with current candidates. No family sweep is added. No global search limit is raised. Registered security/command features rank before generic field-rich observations, with stable evidence-ID ties.
* `assistant_objectives`: selection uses existing registered security semantics and execution-feature rules. Command, script, rule, action and user fields get useful semantic priorities. These selection signals do not prove maliciousness or successful execution.
* `Assistant.execute`: a resolved original interpretation uses the existing semantic page, up to its existing 40-field cap. Spaced EventData names are recognized; complete name/ordinal/value triples remain intact. Ordinary `/original` pagination remains available. Command-only retrieval filters by each record's own EventData names, never another record's ordinal labels.
* `assistant_collaboration.explain`: receives current original pages, artifact availability, coverage, relevant deterministic calculations, analyst context, and at most four / 2,048 UTF-8 bytes of related historical notes. Only notes mentioning current original IDs qualify. They are explicitly unverified and cannot substitute for missing original support. No whole-history prompt is added.
* `assistant_presentation`: deduplicates supplied indicators, identical repeated warnings and historical prose; avoids a second chronology when the same pages already show clocks. Known IDs/pointers in AI prose render as aliases/labels. Original field values and structured answers are unchanged. The opening input is labeled investigative input, not automatically an incident assertion.

## Reference resolution and limits

Examples include "Explain the earlier PowerShell block", "Return to the Defender alert involving powershell.exe", "What was the command in that alert?", and "Compare this event with the earlier download". A unique matching original resolves without classifier inference. The actual interpretation uses fresh current-view originals and one no-tool model request. A command-only question remains deterministic.

Matching uses original retained fields and typed descriptors, not invented entities in historical AI prose. Qualified descriptors do not silently prefer the selected record. Multiple matches return a bounded choice page; numbered selection bypasses classification. Up to five matches detect overflow of the four-choice page; narrow the description if necessary. A subject-free deictic request may use the explicitly selected record. An unresolved reference is not replaced by a generic summary.

"Did this process run again?" can reuse an unambiguous original executable identity with the existing scoped execution search. It does not certify repetition or successful effects from a filename match. More complicated referents require clarification. A comparison can include the selected record and the uniquely resolved earlier record; temporal meaning and uncertainty remain explicit.

Supported deterministic security descriptors reuse the existing provider/channel-qualified Defender registry. This is not a universal natural-language resolver for every security product. Browser/file descriptors and explicit technical literals are also supported. It is conservative, bounded matching, not semantic understanding of arbitrary conversational history. Large histories can omit matching records beyond the choice/selection limits; omissions are not evidence of irrelevance. A lost field that was never retained cannot be searched as historical knowledge.

## Disclosure, availability and safety

Retrieved, prepared, and dispatched originals remain distinct through the existing journal and exposure tables. Rehydration uses the same source/time scope and read view; worker authorization, cancellation, cleanup, request admission and disclosure budgets remain in place. No cross-session resume authority is created. Packet construction retains full worker-page digest matching; display filtering is not an alternative evidence authority.

The model receives known available/unavailable/unknown family information plus bounded search coverage and field omissions. Instructions distinguish unavailable acquisition, unsearched/incompletely searched data, empty results and operational context. Family presence does not imply that a particular event exists. No exhaustive availability scan or new autonomous loop is introduced. Context-question appropriateness remains a model-quality acceptance item: diagnostics label it an **unverified model context request**, not a deterministically proven operational question.

AI prose remains unverified. A recorded block is not successful payload execution; process creation is not proof of all intended effects; Prefetch and filesystem times retain their different meanings. No deterministic semantic-entailment validator was added.

## Diagnostics and validation

`assistant_turn_metrics` records routing/service, subject types/counts (not literal values), historical resolution, retained records selected/included, newly retrieved/disclosed records, current represented fields, omissions, availability, operation/request counts, request bytes, reported tokens, inference/retrieval/total seconds and contextual-question classification. The private journal retains original arguments and evidence; the diagnostic report omits their values. Existing per-operation/cache events retain finer durations and coverage. Token usage in the scripted scenario is synthetic, not inference performance.

`tests/test_conversational_continuity.py` checks equivalent references, safe ambiguity, original-vs-model authority, read-view binding, bounded prior context, repeated-execution identity, comparisons, presentation immutability and the actual multi-turn pipeline. Existing focused suites cover source/time restrictions, disclosure, local context admission, cancellation, replay and exploratory compatibility.

The retained script `scripts/diagnose_conversational_continuity.py` creates only a disposable synthetic case: ordinary and suspicious process commands, script content, Prefetch, related and unrelated blocks, and initial omitted rule/user details. It exercises broad discovery, focused reasoning, literal search, historical deepening, ambiguity, numbered choice, analyst context, follow-up and summary. It compares two reconstructions, checks the case SHA-256 and confirms worker exit. Its scripted response proves application plumbing, **not live model reasoning quality**.

Measured synthetic acceptance (`.local6202-acceptance-5`, two ordinary commands plus suspicious/script/Prefetch/security fixtures):

| Turn | Model requests | Original/service operations | Elapsed | Result |
|---|---:|---:|---:|---|
| Broad discovery | 2 | 11 | 2.33 s | Relevant block selected |
| Focused suspicious PowerShell | 1 | 15 | 2.29 s | Two relevant historical originals included |
| Literal execution search | 0 | 10 | 1.48 s | Deterministic retrieval |
| Historical event details | 1 | 1 | 0.64 s | 30 original fields; rule/user/script details added |
| Historical command | 0 | 1 | 0.45 s | Command fields shown |
| Ambiguous historical reference | 0 | 0 | 0.27 s | Explicit choices |
| Numbered interpretation choice | 1 | 1 | 0.57 s | No classifier call |
| Analyst context | 1 | 0 | 0.58 s | Attributed assertion, no evidence search |
| Contextual interpretation | 2 | 1 | 0.84 s | Classification plus interpretation |
| Summary | 0 | 0 | 0.34 s | Retained findings, alias prose |

Six execution-population cache hits were recorded. Request bytes and synthetic reported usage are in `report.json`. The increase in focused operations includes bounded rehydration of prior original pages; this is not a claim of faster private-case retrieval. Both reconstructions were identical; fixture SHA-256 was unchanged; worker exit was confirmed.

Focused regression results (existing Python 3.14 environment; no full suite):

| Selection | Result | Recorded log |
|---|---|---|
| New continuity + existing assistant-mode regressions, final correction | **38 passed**, 127.05 s | `.local6202-correction-7.log` |
| Routing/retrieval + collaboration | **38 passed** in the earlier combined selection | `.local6202-focused-2.log` (52 passed / 1 new-test failure in 116.10 s; the new fixture assertion was corrected and rerun) |
| Expanded safety/provider/context selection | Initially **137 passed / 2 failed**, 262.84 s | `.local6202-safety-4.log` |
| Those two failures | Both pass in the final 38-test correction selection | Existing natural-routing and inference-count assertions were preserved |
| Final diff check | Passed | `git diff --check` |
| PowerShell command blocks | All three parse with zero syntax errors | Parsed without executing checkout updates or live commands |

The safety failures exposed an actual resolver regression: the conjunction in "evidence that this process established persistence" was mistaken for a historical reference. Exact registered commands now retain precedence and that conjunction is excluded. The earlier analyst-assertion regression and dictionary-note presentation error were also fixed. No existing safety or forensic test assertion was weakened. Across these scoped runs, all **194 distinct selected tests** have passing results; this is not a claim that the complete repository suite ran.

The final correction suite also reran the full new multi-turn synthetic diagnostic and deterministic reconstruction on the final resolver. All evidence immutability, worker cleanup and request-count assertions passed. Live model acceptance remains pending.

## Offline Windows acceptance


Run after the analyst has committed/pushed and the existing regular Python dependencies are available. The following block updates the clean `C:\tmp\locard` checkout, checks source version, retains failures, runs only synthetic/loopback regressions and creates a hash-verified report ZIP. It does not install dependencies, access private evidence or contact a model.

```powershell
Set-Location 'C:\tmp\locard'
$out = Join-Path $env:TEMP ('locard-6202-' + [Guid]::NewGuid().ToString('N'))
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
    if ($version.exitCode -ne 0 -or (Get-Content (Join-Path $out 'version.txt') -Raw) -notmatch '\b6\.202\b') { throw 'Expected source version 6.202.' }
    $results += Run-Check 'focused-tests' 'python' @('-m','pytest','tests/test_conversational_continuity.py','tests/test_investigative_routing_retrieval.py','tests/test_collaborative_investigation.py','tests/test_assistant_mode.py','tests/test_assistant_intake.py','tests/test_assistant_continuity.py','tests/test_preliminary_investigation.py','tests/test_conversational_ai.py','tests/test_conversational_provider.py','tests/test_local_context.py','tests/test_local_parity_bootstrap.py','-q','--tb=short','-p','no:cacheprovider','--basetemp',(Join-Path $out 'test-temp'))
    $results += Run-Check 'synthetic-collaboration' 'python' @('scripts\diagnose_conversational_continuity.py','--output',(Join-Path $out 'synthetic'))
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

This may disclose evidence and incur provider charges. Keep the existing provider/model and limits. Review the displayed case/source/time/disclosure authorization before approving. No live testing was performed during development.

```powershell
Set-Location 'C:\tmp\locard'
python locard.py --version
$casePath = Read-Host 'Existing case.db path'
$sourceId = Read-Host 'Approved source ID'
$start = Read-Host 'Inclusive approved ISO timestamp with UTC/offset'
$end = Read-Host 'Exclusive approved ISO timestamp with UTC/offset'
python locard.py --db $casePath investigation chat --mode assistant --source $sourceId --start $start --end $end
```

In a case where the corresponding evidence exists, try:

1. `What suspicious activity occurred during the authorized time window?`
2. `Were there any suspicious PowerShell executions during the investigation window?`
3. `Find all recorded executions of powershell.exe.`
4. `Earlier you identified a PowerShell execution attempt blocked by Defender. Tell me more about that event.`
5. `What was the command in that PowerShell Defender alert?`
6. `Tell me more about the blocked execution you found earlier.` If several records match, select the intended displayed number. No arbitrary choice should occur.
7. Supply truthful operational context, naturally or with `/context <statement>`.
8. `Does this context change your interpretation?`
9. `/summary`, `/details`, `/original`, then `/exit`.

Also test an earlier download/file reference or comparison when those records exist. Use the real subject from your authorized case rather than assuming these example names exist. A useful answer must distinguish original observations, intervention, possible intent, alternatives and successful effects. Check actual rule/user/command fields, coverage omissions and context questions. An empty or incomplete search is not proof of absence. The initial input must remain a question unless you actually asserted an incident.

Literal execution search should require zero inference; historical interpretation should require one request after unambiguous resolution; command-only retrieval should require none. The current request should include the relevant original fields, not merely a historical AI claim. Confirm that requesting more detail adds original information where available, and that source/time limits and cancellation still apply.

The completed session directory is printed on exit. Keep it private. Provider-free reconstruction into a new directory:

```powershell
$transcript = Read-Host 'Readable completed conversation session directory'
$replay = Join-Path $env:TEMP ('locard-replay-' + [Guid]::NewGuid().ToString('N'))
python scripts/diagnose_investigative_memory.py --reconstruct $transcript --output $replay
```

## Remaining limitations

* Live relevance and factual quality still need analyst acceptance; scripted providers cannot prove them.
* Selection stays bounded to four original pages. Deepening does not promise every field fits. Full original pagination, structured omissions and coverage remain available.
* Historical note selection requires an explicit matching original ID; unrelated or alias-only prose is deliberately not carried forward automatically.
* Complex natural-language descriptions can require narrowing or manual choice. No model-based historical resolver or additional classifier loop is introduced.
* Context-question guidance is a prompt contract, not a semantic classifier that guarantees the model will never ask a redundant question.
* UI alias substitution applies to known references in explanatory prose, never arbitrary original values or unknown identifiers. Technical output retains exact identities and pointers.
* Source version checking in the development environment printed an existing session-audit-degraded warning before `Locard 6.202`. No audit configuration was changed or repaired as part of this release. Review audit storage if the warning also appears in the acceptance environment.
