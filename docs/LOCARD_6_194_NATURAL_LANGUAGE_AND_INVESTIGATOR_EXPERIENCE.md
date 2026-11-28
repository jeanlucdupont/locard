# Locard 6.194 — Natural-language intake and investigator experience

## Status and confirmed diagnosis

November 28, 2026. Started from clean committed 6.193 (`72dd2da`). `pyproject.toml` now declares 6.194 as the sole version authority. Text interface only; no dependencies, ingestion, original evidence schema, model, GPU, server or web changes. No live inference or real-case access, commit or push.

The investigator reports that Qwen returned no usable initial search for two questions that contained an executable name. Console timings (1.7–7.3 s classification, 7.4 s answer; 6.2 s manual classification; 19.0 s interpretation) are supplied observations, not controlled benchmarks. Numbered exploration and subsequent services worked. The parent service was not exercised in that supplied transcript.

Source-confirmed 6.193 paths in `assistant.py::ask/execute` explain both displayed outcomes:

- A structurally valid corroboration intent with no entities and empty current entities returned “Supply an explicit indicator” without executing a search. No application extractor preserved the literal executable before classification.
- Any rejected classification was collapsed into one generic clarification message, obscuring syntax versus entity/reference/contract problems.

The actual historical raw classification replies were not supplied or inspected. It is **not established** which field or response shape caused those live failures, nor whether contract complexity was the specific cause. Scripted reproductions demonstrate reachable failure shapes, not reconstruction of the historical model output.

## Intake and registered routing

`assistant_intake.py` separates bounded literal extraction from model interpretation. `Assistant.ask` journals the question, candidates/spans, extraction duration, classifier attempt/response, validation outcome, application mapping and selected service. Candidates survive rejected classification in session context; they remain unverified investigator input.

`assistant-candidates-v1`: at most 16 unique literal values, each at most 512 UTF-8 bytes, extracted from the existing maximum 8,192-byte question. Original case/spelling and source spans are retained against the credential-redacted question. Quoted paths preserve spaces; unquoted paths with spaces remain ambiguous. Nested path/URL substrings are not separately promoted to identifiers. Omitted candidates are explicitly counted. These are token candidates, not semantic understanding or evidence.

| Candidate | Application mapping / restriction |
|---|---|
| `.exe` / `.scr` basename, including quoted names | Corroboration means existing EVTX normalized process-name matching, not proof of successful effects |
| Full Windows path | Process timing/command/parent intents may use existing EVTX process matching. Generic corroboration asks file-versus-process clarification rather than silently substituting MFT activity. Existing structured path/search APIs remain available |
| IPv4/IPv6 | Validated with `ipaddress`; existing EVTX IP filter, not comprehensive network attribution |
| HTTP(S) URL | Existing Browser URL filter; no inferred download/execution attribution |
| Explicit Registry path | Existing Registry key filter and its existing temporal semantics |
| Domain/hostname-like token | Qualified candidate only; no guessed hostname-versus-URL mapping |
| MD5/SHA1/SHA256/SHA512-shaped hex | Candidate only; no new hash search |
| ISO timestamp | Preserved, but requests scope/meaning clarification. No timezone guessing or approval expansion |
| Unquoted path with spaces / unsupported context | Clarification; no partial-path search |

`.com` is conservatively treated as domain/hostname ambiguity rather than automatically assuming a Windows executable. Ordinary document extensions are excluded from domain extraction. This is intentionally not exhaustive IOC extraction.

### Compact classification

`assistant-intent-v2` has exactly `contract`, `intent`, `candidate_ids`, `evidence_ref`, `clarification`. The model selects application-owned `C#` references and currently offered session-local `E#` references, without reproducing source IDs, literals, provenance or arbitrary filters. No low-level tools are advertised. Original narrative, current question, bounded candidates/current entities, selected record and authorization limits are supplied.

Strict JSON and closed-contract validation distinguish invalid syntax/structure, unsupported intent, invented candidate/reference, ambiguity, missing information, unsupported mapping, authorization limitation and provider failure. An unknown `C#` never falls back to another candidate. A valid corroboration intent with an empty candidate selection can use one independently extracted applicable candidate. Multiple unresolved candidates require clarification. This is application input resolution, not repair of model-generated arguments.

Existing explicit `assistant-intent-v1` callers remain supported, as do strictly validated legacy classifier responses; arbitrary fields or unsupported entities remain rejected. The old empty-entity corroboration shape benefits from the same unique-candidate rule. Retained historical journals are replayable; replay does not execute or renew approval.

### Zero-inference direct request

Only an anchored `Search for [the] process <one explicit executable>.` request bypasses classification. Quotes and terminal sentence punctuation are accepted. Extra clauses, multiple candidates, unsupported types or other questions do not trigger a regex intent guess. Numbered selections, explicit original/status/summary controls and deterministic rendering also avoid inference. General questions still require AI interpretation of intent.

Provider failures are recorded with safe categories and no retry or fallback. Ordinary clarification text is application-owned; raw authorized responses remain in the private journal for diagnosis.

## Preserved forensic contracts

All six artifact families, ten low-level tools, pinned read view, source/time authorization, containment, cancellation, exact exposure accounting, original verification and exploratory mode remain in force. `assistant_io.operation` uses existing deterministic adapters. New extraction does not authorize a source, time window or evidence ID. Record eligibility and labeled out-of-window context follow existing approval.

Statuses now distinguish exploratory `evidence_discovered`, indicator `matching_indicator_found`, negative returned matches, clarification and unavailable results. Neither is mislabeled as semantic corroboration of the whole narrative. The unassessed narrative remains separate; no contradiction is manufactured from absence.

Before/after retains bounded same-host retrieval and original timestamp semantics. Results distinguish returned observations, no returned observations, unavailable/ambiguous anchor and failed search. Three five-record pages per available family and ten displayed records remain explicit limits; later activity can still be omitted. An empty result does not assert that no activity occurred. No process-tree, network or persistence capabilities were added.

## Investigator-facing interface

Assistant consent shows case, sources, window, artifact authorization, read-only access, provider/model, local/external disclosure, relevant selected budgets, cancellation and bounded out-of-window context. Enter `details` before approval for the original full technical view. Approval is still explicit. Local server generation cancellation remains unconfirmed and is stated. `--verbose` exposes technical consent and operations.

Routine preparation uses readable phases, not internal function names. Fast per-record hydration messages are suppressed only in concise terminal presentation. Long-operation liveness and elapsed time remain visible; diagnostic events keep original names. Liveness does not claim useful model reasoning.

`assistant_presentation.py::render` consumes structured results without querying evidence. Answers lead with the requested result. Nulls/provenance-only fields are omitted from concise display, but missing requested command/parent/time data is explicitly reported. Full fields, nulls, pointers, flags and provenance remain available. Known exact normalized/EventData duplicates can be hidden in concise display; different timestamp meanings are not merged merely because values match.

| Control | Behavior |
|---|---|
| Number | Executes the displayed registered action without classification |
| `/select E1` | Selects a known record from this session; no guessed aliases accepted |
| `/original` | Full technical first original page, including identity and nulls |
| `/original next` | Next full page; internal offsets remain hidden |
| `/details` | Last structured result, coverage, full identifiers and technical detail |
| `/actions` | All retained registered actions; default menu shows at most five |
| `/summary`, `/summary next` | Consolidated findings and bounded further pages |
| `/status` | Existing resource/provider/session status |
| `/exit` | Investigator ends the session |

Record selection is grouped separately from action suggestions. All supported actions remain accessible; short menus do not remove functionality. Full evidence IDs are replaced in concise display only, never in authority/verification contracts. AI prose is explicitly unverified and can have known full-ID citations displayed as equivalent aliases.

## Aliases, summary and memory

The private reconstructable workspace projection advances to schema version **2**; this is not a forensic case migration. It adds:

- `assistant_aliases`: unique original EID and integer display number. Allocation follows journaled original retrieval order, is stable within that session and deterministically reconstructs. An alias alone never grants disclosure or original-value authority.
- `assistant_findings`: indexed exact `(eid, pointer, descriptor digest)` projections with first/last event references. Repeated complete values with identical qualifications deduplicate; changed values/qualifications remain distinct. Missing basis labels are normalized to their existing retained/derived classification for deduplication, without changing stored original results.
- `assistant_summary_notes`: exact-digest deduplication of limitations, unresolved application answers and unverified interpretations. No semantic merging of different hypotheses.

The authoritative JSONL journal remains append-only. Existing journal-first transaction/reconciliation controls apply. Only fresh projections are opened; historical journals reconstruct into a new workspace. Existing sidecars are not migrated or edited. Projection fingerprints naturally differ across projection schema versions, not evidence versions.

Summary SQL selects across the session, rather than replaying the last six answers. Each page contains at most 80 fields/64 KiB, and at most eight notes per category with a 96 KiB combined field/note cap. Whole items are omitted, not silently shortened. `/summary next` exposes further fields; complete notes/history remain in the journal. Chronology shows at most 20 parseable qualified timestamps from that page, in recorded-clock order, not causal order. The current investigative selection is preserved when a summary is requested.

No unbounded journal load or new forensic database is used for summaries. Exact values in the derived summary are presentation history, not a substitute for fresh original verification. Original case bytes remain read-only.

## Interpretation and performance

Focused instructions distinguish a provider/channel-qualified process-creation record from uncertain completion of intended command effects. They request command structure, plausible purpose, relevant arguments, benign alternatives, supported suspicious features and evidence needed to distinguish alternatives. They prohibit inferring functionality from a filename. Valid citations remain distinct from semantic proof.

No additional inference is used for rendering, menus, summary consolidation, explicit supported process searches or numbered actions. Token-aware local admission/parity and OpenAI adapters are unchanged. Timings retain extraction, classification, deterministic service, interpretation, total answer and CLI rendering durations, request counts and usage. Provider duration includes transport; it is not pure generation throughput.

## Validation

Recorded November 28, 2026 using `.dependency-check-6175\Scripts\python.exe`, pytest with `-q --tb=short -p no:cacheprovider` and isolated temporary directories:

| Focused set | Result |
|---|---|
| Assistant intake/mode and provider compatibility (initial integration) | 54 passed, 83.92 s |
| `test_assistant_intake.py`, `test_assistant_mode.py`, `test_investigative_memory.py`, `test_investigative_progress.py`, `test_preliminary_investigation.py` | 85 passed, 199.68 s |
| `test_local_context.py`, `test_local_grammar.py`, `test_conversational_ai.py` | 71 passed, 72.60 s |
| Additional full-path service-disambiguation regression | 1 passed, 7.40 s |

These sets overlap; do not sum them as unique tests. The additional path test verifies that a full path cannot silently become a file search while an explicit process-timing mapping preserves the exact path and performs no inference or lookup during mapping. The diagnostic mock scenarios separately retain an initial classifier failure while completing subsequent independent checks. Summary tests cover more than six turns, exact-value deduplication, stable aliases and two equal reconstructions; fixture hashes check unchanged original data. Updated old assertions concern the approved menu ordering, consolidated summary shape and explicit result statuses, not weakened evidence or authorization checks.

The full acceptance PowerShell block parses successfully with the PowerShell parser. `git diff --check` passes. Synthetic/mock tests are not actual Qwen acceptance. No full suite, real-case access or live provider calls.

## Windows acceptance

Use the existing regular Python environment and checkout `C:\tmp\locard`, and already-running CUDA Qwen3-4B Q4_K_M server (32768 context, endpoint 8080, alias locard-local, existing RAM-based KV/GPU settings). No restart, reconfiguration or reinstall.

The automated scenario has ten turns: broad incident intake, direct process search, explicit record selection, timing, command, interpretation, surrounding activity, original inspection, negative direct search and consolidated summary. It does not abort independent scenarios because broad classification failed. Broad-intake and direct-search checks remain separate; later success never erases an earlier failure.

It retains all questions, candidates, actual classifier responses, safe rejection reasons, dispatch origin, original service results, presented structured answers, readable conversation, timing, provider usage, full journal/workspace and two independent reconstructions. Review model meaning/quality separately from infrastructure checks. The optional manual session uses the same disposable synthetic case under a new authorization.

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
if ($LASTEXITCODE -ne 0 -or "$version" -notmatch 'Locard 6\.194\b') { throw "Expected 6.194; got $version" }
$version
$serverLogs = Read-Host 'Existing server log paths, separated by semicolons (blank if unavailable)'
$root = Join-Path $env:TEMP ('locard-6194-' + [guid]::NewGuid().ToString('N'))
$run = Join-Path $root 'completed-run'
$stage = Join-Path $root 'archive-staging'
New-Item -ItemType Directory -Path $run,$stage | Out-Null
try {
    $version | Set-Content -LiteralPath (Join-Path $run 'version.txt') -Encoding utf8
    git rev-parse HEAD | Set-Content -LiteralPath (Join-Path $run 'revision.txt') -Encoding utf8
    # Progress remains visible on stderr and is also retained privately by Python.
    $ErrorActionPreference = 'Continue'
    & $python scripts\diagnose_local_provider.py --endpoint http://127.0.0.1:8080 --model locard-local --context 32768 --timeout 600 --synthetic-investigation --assistant --output-tokens 2048 --diagnostic-requests 12 --progress --output-dir (Join-Path $run 'synthetic') | Set-Content -LiteralPath (Join-Path $run 'stdout.json') -Encoding utf8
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
        # /original ; /original next ; /details ; /actions
        # Search for the process absent-fixture-6194.exe.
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

The acceptance block uses complete one-line redirections, checks ZIP creation, snapshots active logs into closed staging files and preserves artifacts after failure. Server log access failure does not stop the server. Review retained content before sharing.

## Remaining limits

Extraction and mappings are deliberately conservative, not exhaustive NLP. Structurally valid intent is not proof of semantic understanding. Domain/hash searches, generic file-versus-process path disambiguation and arbitrary requested time changes remain limited; no unrelated search is substituted. Parent correlation is still limited to recorded identity. Before/after and summary output remain bounded. Useful actual Qwen classification and interpretation require manual acceptance; no model-quality success is inferred from mocks.
