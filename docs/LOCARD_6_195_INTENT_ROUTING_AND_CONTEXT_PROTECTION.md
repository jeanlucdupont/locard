# Locard 6.195 — Intent routing, context protection and search continuation

## Baseline and diagnosis

November 28, 2026. Started from clean committed 6.194, `7d0a4c4`. Application version is 6.195 in `pyproject.toml`. No model/dependency/server/GPU, acquisition, ingestion, original database, low-level tool catalog or web changes. No real-case access or live inference during development.

The release request reports actual retained 6.194 results (not newly measured here):

| Metric | Automated | Manual |
|---|---:|---:|
| Turns | 10 | 20 |
| Inference requests | 3 | 13 |
| Deterministic operations | 20 | 39 |
| Preliminary operations | 9 | 33 |
| Subsequent successful operations | 11 | 6 |
| Failed operations | 0 | 0 |
| Input/output/total tokens | 2267 / 231 / 2498 | 6578 / 445 / 7023 |
| Active seconds | 28.1798695 | 74.2116769 |

Automated elapsed was 30.7382812 s; exit 0, all ten-turn checks passed. The reported manual run `d0e13f576240404bbed560d85ebb61b1` had 24 preliminary original hydrations, no context consolidation, normal termination and confirmed worker/read-view closure. The supplied report records SQLite integrity/foreign-key checks, unchanged original hash and equal reconstructions. These are user-supplied historical results; this change does not claim a new inspection of the archive.

The six failed manual questions (launcher, Internet attribution, created files, persistence, all matching executions, recommendations) each received the same structurally valid response:

```json
{"contract":"assistant-intent-v2","intent":"corroborate_incident","candidate_ids":["C1"],"evidence_ref":null,"clarification":null}
```

This is **incorrect semantic routing**, not malformed JSON. Source inspection confirms the cascade in the former `Assistant.execute`: corroboration cleared `evidence_ids`, `selected` and inspection offsets; `finish` then made selection depend on the number of returned records. Thus E2 could be lost after the wrong search, leaving later correctly classified anchored services ambiguous. Historical-narrative overemphasis is a model-behavior hypothesis, not a proven cause of Qwen's decisions.

## Classification and admission

`assistant_routing.classify` is the single production classification function, also called by the retained classification diagnostic. The compact V2 shape remains unchanged; its intent vocabulary adds `matching_records`, `recommendations`, `unsupported_network`, `unsupported_files`, `unsupported_persistence`. Existing strictly validated V1 callers remain supported.

The model receives the **current question**, current extracted candidates (or historical candidates explicitly labeled as prior investigator input), selected alias, bounded offered aliases, active-search presence and approved window/families. It no longer receives the original incident narrative as classifier context. `assistant_intake.CLASSIFY` defines each high-level service, especially parent versus corroboration and unsupported attribution. No ten-tool catalog is supplied. Original narrative remains preserved for the investigation summary.

`assistant_routing.compatible` is a conservative service precondition, not a general semantic validator:

- After a search exists, a model-proposed corroboration requires a genuinely new literal candidate. A historical candidate or repeated same candidate is insufficient. Otherwise clarify without a query or selection reset.
- Use an explicit `Search for the process ...` command to deliberately repeat a search. This can conservatively reject a valid paraphrase; it is preferable to silently rerunning an unrelated search.
- A record-specific question naming a different entity cannot silently use the old selected record. A conflicting/missing entity binding requires clarification.
- Continuation belongs to the existing search, not a newly named indicator.
- Structural validation and exact candidate/reference membership are still mandatory. A new candidate alone does not prove semantic correctness; finite guards cannot guarantee arbitrary model understanding.

Exact, conventional question forms have optional direct registered routing (parent, recorded command, original, matching pages, recommendations, unsupported attribution, summary), alongside the existing narrow direct process search. These are enumerated shortcuts, not unrestricted regex NLP. Diagnostics distinguish `direct_registered_question`, `direct_literal_request`, `numbered_selection` and `model_proposal`. The dedicated diagnostic forces real classification, so shortcut success cannot conceal a wrong model answer.

No repair inference, voting, automatic retry or autonomous service loop was added.

## Selection and focus rules

`Assistant` keeps `explicit_selected` separate from `evidence_ids` (current result page), `search_population`, question-specific result references, current `entities`, original indicators and original narrative.

| Event | Explicit selection |
|---|---|
| `/select E#` or explicit record-selection action | Replaced by that known session record; concise overview, no original cursor advance |
| Timing, command, parent, interpretation, surrounding results | Preserved even when result records differ |
| Unsupported question, clarification, classifier failure | Preserved; no unrelated search |
| Summary or recommendations | Preserved; no evidence inference |
| `/more` | Preserved while result page changes |
| Deliberate repeat search of same artifact/filter/value | Preserved; starts a newly recorded search history entry |
| Successful search for a genuinely different indicator, including a negative result | Cleared, so the previous process is not reused |
| Failed preparation with no accepted result | Previous focus/cursors preserved |
| Explicit exploratory discovery | New search focus, selection cleared after preparation |

Same-indicator comparison ignores provenance wording, not forensic values. Without explicit selection, a unique result may serve as implicit context. Timing/command/parent services may inspect several current records; surrounding activity, original inspection and interpretation require a unique anchor. Full evidence IDs and worker-side authorization remain authoritative; aliases are presentation references only.

## Continuation, coverage and history

`assistant_search.begin/continuation` reuse `search_evidence`, `preliminary_original`, the existing pinned worker and its source/window constraints. Initial search operation arguments are read from the journal-derived action table, not regenerated by AI. Pending original IDs and returned next offsets form the current cursor. `/more`, a displayed matching-record action, or an explicit same-indicator all-matches request advances the cursor, never silently restarts page one.

Each action hydrates/displays at most three further originals. “All” therefore means access to the retained population through bounded pages; it does **not** promise a single exhaustive response. The eight-record fixture is available as 3 + 3 + 2, and exhaustion performs no new lookup. No lifetime record quota is introduced. Existing optional resource limits, cancellation, worker checks and read-view validation still apply. A failed search keeps its cursor; original hydration failure retains pending IDs for an explicit later action. No automatic retry occurs.

`assistant_search_seen` prevents repeated display within a search using an indexed `(search_id, eid)` primary key. `assistant_search_pages` records initial/continued pages, indicators, original IDs, coverage, failures and further-page availability, indexed by search and sequence. Journal append precedes SQLite projection; existing transactional/idempotent reconciliation applies. Fresh workspace projection version is **3**, including SQLite `user_version`; no evidence schema or existing sidecar migration occurs. Both tables participate in deterministic reconstruction fingerprints.

Structured counts distinguish returned candidates, hydrated/displayed originals, native coverage counters and AI exposure. Exact total matching population remains unknown rather than issuing an extra count query. Retrieval does not itself disclose original values to AI. Next-offset exhaustion does not remove candidate/time/coverage limitations. Summary history is selected with indexed bounded SQL, capped at 80 entries and 16 KiB; additional history remains in the authoritative journal. Original and subsequent positive/negative indicators survive a new negative search.

## Original inspection and presentation

Selecting a record uses substantive original overview fields without advancing an inspection cursor. `/original` and natural-language original requests start at offset zero. Only `/original next` advances the user inspection cursor; exhaustion is explicit and does not silently restart. Other services' rehydration is independent. Failed inspection does not advance its cursor. Full identity, pointers, nulls, truncation, provenance and qualifications remain available through technical original output and `/details`.

`assistant_presentation` remains a pure renderer. Matching EVTX results use a concise alias/time/command list, with shared provider/channel/event metadata shown once only when exact complete values agree; differences remain visible. It does not hardcode the fixture or equate all process matches with successful command effects. `/select E#` references are separate from numbered actions. Continuation is prioritized when available; selected-record services remain available through `/actions`.

Timing, command, parent and interpretation receive question-relevant concise limitations; full original limitations remain in structured results. Summary suppresses routine provenance/normalization fields while preserving original references. Different timestamp meanings are not collapsed. It includes original objective/indicators, bounded search history, current indicator/selection, retained observations, recorded chronology, unverified interpretations and unresolved notes. It is not a new evidence authority.

`recommendations` is deterministic: it offers existing record/continuation services, identifies additional telemetry that may be needed and separately labels unimplemented network/file/persistence attribution. It performs no evidence search or inference. Unsupported capability is distinct from a supported service returning no parent/command/time fields. Neither establishes absence of activity.

The interpretation request puts the actual question and substantive original pages ahead of historical context, retains the compact process-creation-versus-effects distinction, and labels output unverified. Meaningful model interpretation still needs human acceptance.

## Retained diagnostics and regression validation

`scripts/diagnose_assistant_intents.py` supplies 22 documented synthetic question/context cases through **production** `classify(..., force_model=True)`. One deterministic baseline search/selection establishes genuine scoped aliases; no forensic service runs for any classified question. Each case retains expected acceptable intent, actual proposal, controlled selection/candidates, compatibility outcome, operations delta, latency and token usage. Provider attempts/responses are retained in the private journal and exported. Reports distinguish correct intent, correct unsupported, appropriate clarification, incorrect intent, invalid output, reference error and provider failure. In particular, a blocked valid-but-wrong corroboration remains **incorrect intent**, not a diagnostic pass.

The diagnostic includes initial/refined searches, timing, arguments, three parent phrasings, before/after, interpretation, three unsupported attribution questions, matching pages, recommendations, unselected anchor, multiple candidates and time expansion. A finite synthetic set is not a general semantic certification.

The ordinary retained assistant scenario has 24 turns. The previous ten-turn checks remain distinct; the additional free-format questions exercise the actual failed manual shapes and timing/before/after. It restores an explicit controlled record before independent scenarios, preserves earlier failures, and reports natural-routing accuracy separately from direct/numbered no-inference checks. The classification-only diagnostic prevents direct shortcuts from substituting for model-quality measurement. All artifacts are retained even if semantic checks fail.

Selection-before/after, routing context, proposed intent, admission rejection, reset reason, search pages, original cursor transitions, service/turn/render/provider durations and recommendation results are journaled. Progress now reports preliminary and subsequent successes separately and a combined total with known-record count; it no longer shows zero successes after successful preliminary retrieval.

Focused validation used `.dependency-check-6175\Scripts\python.exe -m pytest`, isolated temporary directories and `-q --tb=short -p no:cacheprovider`:

| Set | Recorded result |
|---|---|
| Assistant continuity, intake and mode | 42 passed in 149.71 s |
| Continuity/routing, investigative memory, preliminary and provider regression set | 66 passed; one stale workspace-version assertion failed |
| Corrected workspace-version test, preliminary, local context/grammar and retained conversation mocks | 66 passed in 128.22 s |
| Retained 22-question intent diagnostic against loopback local mock | 1 passed in 57.72 s |
| Final eight-record and large-population cursor checks | 2 passed in 13.95 s |
| Final preliminary counters, semantic-failure accounting and selection/reference checks | 3 passed in 9.39 s |

Sets overlap; these are not additive unique-test counts. The workspace test now explicitly expects version 3 rather than 1; transaction rollback/idempotency assertions remain intact. Other updated old tests select actions by their displayed intent rather than assuming timing is always menu item 1, include the new recommendations action, and assert current parent wording. Mock conversation fixtures now supply the additional free-format timing/before/after responses and assert six model requests for the expanded 24-turn scenario. The deliberately wrong proposal in the cascade test remains wrong and is rejected without dispatch.

Checks include exact E2 command retention after the wrong model proposal, original cursor independence/exhaustion, unchanged fixture hash, controlled worker closure, equal reconstructions, unsupported-operation non-dispatch, failed/expired/cancelled continuation, stable aliases, 3+3+2 pagination without duplicates, a 40-match paged population with zero inference, and invalid references. Original evidence and historical transcripts are untouched.

The complete PowerShell block passes parser syntax validation; `git diff --check` passes. No full suite, real evidence, live provider request, commit or push. Actual Qwen intent and interpretation quality remain untested by these mocks.

The launcher version smoke check printed `Locard 6.195` and also emitted `Warning: session audit coverage degraded; required actions are blocked. Review audit diagnostics/storage.` in the development environment. Its cause was not investigated in this release; no audit settings were altered and no required forensic action was attempted. This is not a claim that the test checkout's audit storage is healthy. Required audit failures must remain fail-closed.

## Manual acceptance

Use the existing regular Python, `C:\tmp\locard`, running CUDA Qwen3-4B Q4_K_M, context 32768, endpoint 8080, model alias `locard-local`, existing GPU and RAM-based KV cache. The following block does not restart the server or install dependencies. The 32/24 request budgets are **diagnostic** limits, not production quotas. Each diagnostic uses a separate disposable synthetic case and fresh authorization. Review actual classifier outputs and interpretation quality, not only infrastructure checks. Archive content can include investigator questions and model responses; review before sharing.

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Set-Location 'C:\tmp\locard'
$python = Read-Host 'Existing regular Python executable (blank for python)'
if (-not $python) { $python = 'python' }
if (git status --porcelain) { throw 'Preserve local changes before updating.' }
git pull --ff-only
if ($LASTEXITCODE -ne 0) { throw 'Update failed.' }
$version = & $python locard.py --version
if ($LASTEXITCODE -ne 0 -or "$version" -notmatch 'Locard 6\.195\b') { throw "Expected 6.195; got $version" }
$version
$serverLogs = Read-Host 'Existing server log paths, separated by semicolons (blank if unavailable)'
$root = Join-Path $env:TEMP ('locard-6195-' + [guid]::NewGuid().ToString('N'))
$run = Join-Path $root 'completed-run'
$stage = Join-Path $root 'archive-staging'
New-Item -ItemType Directory -Path $run,$stage | Out-Null
try {
    $version | Set-Content -LiteralPath (Join-Path $run 'version.txt') -Encoding utf8
    git rev-parse HEAD | Set-Content -LiteralPath (Join-Path $run 'revision.txt') -Encoding utf8
    # Progress remains visible on stderr and is also retained privately by Python.
    $ErrorActionPreference = 'Continue'
    & $python scripts\diagnose_local_provider.py --endpoint http://127.0.0.1:8080 --model locard-local --context 32768 --timeout 600 --synthetic-investigation --intent-recognition --output-tokens 2048 --diagnostic-requests 32 --progress --output-dir (Join-Path $run 'intents') | Set-Content -LiteralPath (Join-Path $run 'intent-stdout.json') -Encoding utf8
    $intentCode = $LASTEXITCODE
    "Intent diagnostic exit: $intentCode" | Set-Content -LiteralPath (Join-Path $run 'intent-exit-code.txt') -Encoding utf8
    # Continue the independent conversation even if classification quality failed.
    & $python scripts\diagnose_local_provider.py --endpoint http://127.0.0.1:8080 --model locard-local --context 32768 --timeout 600 --synthetic-investigation --assistant --output-tokens 2048 --diagnostic-requests 24 --progress --output-dir (Join-Path $run 'synthetic') | Set-Content -LiteralPath (Join-Path $run 'stdout.json') -Encoding utf8
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    "Synthetic exit: $code" | Set-Content -LiteralPath (Join-Path $run 'exit-code.txt') -Encoding utf8
    # Optional human interaction with this disposable fixture, never a real case.
    $scopeFile = Join-Path $run 'synthetic\manual-scope.json'
    if ((Test-Path -LiteralPath $scopeFile) -and (Read-Host 'Open the interactive synthetic assistant now? [y/N]') -eq 'y') {
        $scope = Get-Content -LiteralPath $scopeFile -Raw | ConvertFrom-Json
        & $python locard.py --db $scope.case investigation chat --mode assistant --source $scope.source --start $scope.start --end $scope.end --local-endpoint http://127.0.0.1:8080 --local-model locard-local --local-context 32768 --output-tokens 2048 --provider-seconds 600
        # Try both formerly failing questions, then select a displayed E#:
        # We suspect reviewer.exe activity during the approved synthetic window. What retained evidence matches?
        # Search for the process reviewer.exe.
        # /select E1  (use a reference actually displayed)
        # When was this process created? What command line was recorded?
        # What launched it? What happened beforehand?
        # What does the command appear intended to do?
        # /more ; /original ; /original next ; /details ; /actions
        # Did this process connect to the Internet? Did it create any files?
        # What should I investigate next?
        # Show me all matching executions of reviewer.exe.
        # Search for the process absent-fixture-6195.exe.
        # /summary ; /summary next ; /status ; /exit
        # Also try your own questions, ambiguous names and numbered selections.
        # Use /summary, /status and /exit. This is a newly approved session.
    }
}
finally {
    $ErrorActionPreference = 'Continue'
    Copy-Item -LiteralPath $run -Destination (Join-Path $stage 'diagnostics') -Recurse
    $snapshots = @(); $n = 0
    foreach ($entry in ($serverLogs -split ';')) {
        $log = $entry.Trim()
        if (-not $log) { continue }
        $n++; $inputStream = $null; $outputStream = $null
        try {
            # Snapshot only a fixed initial extent; never archive the active file.
            $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
            $inputStream = [IO.File]::Open($log, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
            $length = $inputStream.Length
            $start = [Math]::Max(0L, $length - 64MB)
            $null = $inputStream.Seek($start, [IO.SeekOrigin]::Begin)
            $target = Join-Path $stage "server-$n.snapshot.log"
            $outputStream = [IO.File]::Open($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
            $buffer = New-Object byte[] 65536
            $remaining = $length - $start; $copied = 0L
            while ($remaining -gt 0) {
                $read = $inputStream.Read($buffer, 0, [int][Math]::Min($buffer.Length, $remaining))
                if ($read -eq 0) { break }
                $outputStream.Write($buffer, 0, $read)
                $remaining -= $read; $copied += $read
            }
            $snapshots += [pscustomobject]@{ source=$log; start=$start; initial_length=$length; copied=$copied; status='snapshot'; limitation='Live log may change; at most last 64 MiB, not an atomic server snapshot' }
        }
        catch {
            $snapshots += [pscustomobject]@{ source=$log; status='unavailable'; reason=$_.Exception.Message }
            Write-Warning "Could not snapshot server log; server left running: $log"
        }
        finally {
            if ($outputStream) { $outputStream.Dispose() }
            if ($inputStream) { $inputStream.Dispose() }
        }
    }
    ConvertTo-Json -InputObject @($snapshots) -Depth 4 | Set-Content -LiteralPath (Join-Path $stage 'server-snapshot-status.json') -Encoding utf8
    $zip = "$root.zip"
    try {
        Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -ErrorAction Stop
        if (-not (Test-Path -LiteralPath $zip -PathType Leaf) -or (Get-Item -LiteralPath $zip).Length -eq 0) { throw 'ZIP missing or empty.' }
        Write-Host "Archive created; review before sharing: $zip"
    }
    catch { Write-Warning "Archive failed. Completed artifacts remain at $run; staging remains at $stage. $($_.Exception.Message)" }
}
```

## Remaining limitations

- Generic free-format model classification can still be wrong; narrow preconditions are not semantic proof. New-indicator descriptions remain subject to model interpretation.
- “All” is explicitly paged; no exact population count is invented. Search completion remains qualified by the underlying retrieval coverage.
- Recommendations and unsupported classification add no process-tree, network, file-attribution or persistence engine.
- Original and summary views are bounded. Full retained history remains in the journal, and summary history omissions are reported.
- Existing optional budgets, local cancellation limitations and provider compatibility constraints remain unchanged.
- No actual Qwen acceptance has been performed during development. The investigator controls completion and any subsequent live test.
