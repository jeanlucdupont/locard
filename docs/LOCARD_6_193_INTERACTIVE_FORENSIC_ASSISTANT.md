# Locard 6.193 — Human-led interactive forensic assistant

## Release boundary

November 28, 2026. Implemented from clean 6.192; `pyproject.toml` is the sole version authority, now 6.193. This is a CLI/application-service vertical slice. No web server, dependency, acquisition, ingestion, forensic schema, GPU or model changes. No live model or real-case access, full suite, commit or push.

The investigator owns direction and completion. Each assistant turn returns control after one registered service. A model answer does not close the session. Existing autonomous functionality and all ten low-level tools remain unchanged and available in exploratory conversation mode.

## Entry points and architecture

| Entry | Behavior |
|---|---|
| `investigation chat --mode assistant` | Human-led intake, bounded classification, deterministic services, focused interpretation when requested |
| `investigation chat` / `--mode exploratory` | Existing conversational autonomous tool orchestration; backward-compatible default |
| `investigation chat --preliminary exploratory` | Existing 6.192 deterministic preparation before autonomous inference |
| Existing inventory/search commands | Unchanged; no classification or broad workflow imposed |

The explicit assistant entry is intentional: this release does not silently change established commands. Assistant mode does not accept exploratory `--preliminary`/`--indicator` flags; narrative extraction supplies validated indicators. Explicit structured intake is also available to application callers and synthetic tests.

`Assistant.ask` in `conversational_ai/assistant.py` owns context and high-level service dispatch. `assistant_io.operation` calls the existing pinned `ChatWorker`, canonical argument validator and existing retrieval adapters; it does not implement SQL against evidence. `assistant_io.infer` makes a single no-tool request via `ModelBackend`, with Session authorization, admission, counters, context measurement, timeout, journal and cancellation. CLI rendering consumes structured results. All services are usable independently of terminal I/O.

Trace: human question → validated intent or numbered suggestion → registered service → exact original results → deterministic answer or one focused interpretation → presented answer and persistent context → human prompt.

## Intake and intent contracts

The original narrative is retained as an analyst assertion in the journal and bounded current workspace context (configured credentials remain redacted). The existing `investigator-intake-v1` is reused for directed/exploratory preparation, approved sources/families/window, exact indicators and provenance. Original narrative preserves reported observations, hypotheses, identities and unresolved questions without pretending exhaustive extraction.

`assistant-intent-v1` has exactly `contract`, `intent`, `entities`, `evidence_id`, `time_reference`, `clarification`. Supported intents are incident corroboration, process timing, command line, parent process, activity before/after, original inspection, interpretation, exploratory, summary, clarification and unsupported. Entities are at most eight existing typed search filters, with artifact, type, value and provenance. Values must occur literally in the current question or previously supplied entities, pass canonical search constraints and belong to approved families. This prevents invented exact identifiers, but does not prove the model chose the semantically correct filter.

The classifier sees the question, original incident, bounded current entities/references, registered intents and approval limits. It receives no forensic tool catalog. Strict JSON parsing, a closed contract, original-value support and context-reference checks reject malformed or invented plans. No automatic repair, retries, SQL, Python or shell execution. Invalid classification produces a clarification result and zero forensic operations.

Requested time changes require clarification and a fresh authorization; the model cannot modify the existing scope. Existing record eligibility allows labeled out-of-window record context under the original grant. An incorrect but structurally valid interpretation of ambiguous natural language remains a model-quality limitation; the approved scope is always enforced independently. No lexical intent guessing has been added.

## Registered services and honest limits

| Service | Implemented behavior | Limitation |
|---|---|---|
| Incident corroboration | Existing directed preliminary searches; semantic original hydration; exact indicators and coverage | Matches partially corroborate indicator presence, not the whole narrative. Narrative semantic status remains not assessable. Contradictions require evidence and are not inferred from absence |
| Process timing | Original timestamp fields with their retained meanings | Does not turn filesystem metadata or a process record timestamp into proven successful payload execution |
| Recorded command line | Original recorded command-line fields from bounded matching records | Multiple matching alternatives remain visible; absent selected fields are not proof that no command exists |
| Parent process | Directly recorded parent fields | No PID-only linkage, comprehensive process tree or independent parent-record correlation |
| Before/after | Original unambiguous timestamp anchor; existing same-host around service over approved available families; five-minute window, directional filtering | Up to four original pages to resolve anchor, up to three five-candidate pages/family, ten displayed. Multiple slots require clarification; incomplete candidate coverage cannot prove absence |
| Original inspection | Ordinary forty-field pages; repeated selection advances an internal cursor | Existing redaction/truncation qualifications remain. End resets to first page; no arbitrary payload growth |
| Interpretation | Rehydrates originals, sends focused no-tool request with evidence/limitations | Explicitly unverified prose; citations alone are not semantic proof. If context cannot fit, pause for narrowing rather than silently dropping necessary fields |
| Summary | Original narrative and up to six recent non-summary answers, whole answers within 128 KiB | Not an exhaustive case report. Historical answers remain in the journal; hypotheses never become facts |
| Exploratory suggestion | Explicitly requested existing deterministic preliminary exploration | No unsolicited broad autonomous loop. Autonomous tool orchestration remains the separate existing mode |

Service results (`assistant-service-result-v1`) separate status, scope, original observations, coverage, ambiguity, limitations, interpretation and suggestions. `corroborated`, `contradicted` or causal claims are not manufactured from a match. Negative results show bounded coverage and offer refinement or explicit exploration; they do not conclude the incident did not happen.

Before/after compares normalized original timestamps while preserving timestamp meanings. Clock skew and timestamp semantics still limit interpretation. Same-time events are not classified before or after. No same-host anchor or an ambiguous timestamp gives an honest unsupported result.

## Context and user interaction

The session persists original narrative, validated analyst entities, current evidence IDs, unique selection, suggested service IDs and per-record inspection cursors as `assistant-context-v1`. Each revision remains in the journal. A different explicit indicator triggers new directed retrieval; it never silently reuses the old record. Multiple matches are displayed as alternatives and specific operations request a selection. Numbered record choices allow selection without copying an internal ID. Numbered service suggestions bypass classification. Free text remains available.

Use `/summary`, `/status`, `/exit` or `/cancel`. Ctrl+C interrupts active work with retained history; CLI shutdown uses existing containment. Provider failure is not retried or redirected to another provider. An unconfirmed local-server generation stop remains outside client containment guarantees.

Suggestions are registered deterministic capabilities, not model permission to execute them. Some may return unavailable/ambiguous results: displayed fields do not imply all parent/timestamp data exists. Only explicit human selection performs the next service.

## Original authority, journal and workspace

Underlying operations journal `tool_attempt`/`tool_result` with `origin=human_led_service`; preliminary operations retain their existing origin. No fabricated assistant tool calls or tool-role history is sent to a provider.

`assistant-evidence-v1` packets bind complete retained result pages to the current read-view digest and approved scope. The workspace checks each exact page digest against existing indexed action results. Preparing a packet does not expose its fields. Only the durable provider attempt projects possible disclosure through existing `disclosures`/`field_exposures`; original verification rules remain unchanged. Altered, redacted or truncated originals gain no additional authority. Read-only original evidence is never modified.

Journal events record questions, validated/rejected intent, selected services, effective arguments, original operations/results, prepared evidence, provider attempts/responses, presented answers, context and phase timings. `meta` stores current context and sequence-keyed answers under indexed keys; summaries use bounded SQL selection, not a full in-memory history. No second evidence database or migration is introduced. Existing journal-first workspace transaction/reconciliation and historical reconstruction remain in force. Reconstructing history never authorizes a new investigation.

## Provider and resource behavior

Classification is one no-tool request when needed. Interpretation is one no-tool request only for the interpretation service. Deterministic/numbered answers do not call inference. These are service semantics, not new production session quotas. Existing analyst request, operation, record, time, token, disclosure and journal limits apply cumulatively.

OpenAI and local adapters omit tool/tool-choice fields for empty catalogs. Existing tool-bearing requests retain their prior wire shape. Local no-tool tokenizer parity is tracked separately from initial tool-bearing and tool-result histories. The first no-tool request still uses conservative byte admission until parity is observed; there is no bypass or cloud fallback.

The compact classifier context and fresh relevant interpretation packet avoid replaying the entire conversation. Too-large mandatory context pauses explicitly. Logs separately record intent/interpretation request duration, deterministic service duration, total answer latency, serialized request bytes and provider token usage. Provider duration includes transport and measurement, not pure token generation throughput. Unknown usage remains unknown.

## Validation

Focused results, November 28, 2026 (uncommitted working tree):

- Assistant services, CLI, negative searches, ambiguity, exact originals, temporal neighbors, prepared-but-unsent exposure, malicious tool responses, cancellation, scope/resource controls, retained mock diagnostic and deterministic reconstruction: **20 passed in 64.87 s**.
- Final investigative progress and retained assistant diagnostic regressions: **13 passed in 30.67 s**. Final selection checks (explicit record reference after an unavailable parent answer, and negative new-indicator clearing): **2 passed in 7.28 s**.
- Existing local context/grammar, local conversational transport and autonomous conversational service: **97 passed in 152.44 s**.
- Earlier combined assistant/preliminary/provider run: **57 passed in 81.50 s**, including 6.192 preparation and the OpenAI no-tool adaptation. Runs overlap; these are not additive unique-test totals.
- The retained seven-turn mock scenario used four inference requests: initial intent, interpretation intent, interpretation, and negative-search intent. Numbered deterministic questions used zero inference. It retained original command fields, complete conversation and two identical reconstructions; synthetic case hashes were unchanged and workers closed.
- Development failures were investigated: the initial no-tool test incorrectly expected token parity before its first response; it now asserts observed parity without bypassing conservative first-request admission. A temporal fixture had contradictory host metadata, correctly rejected by the existing same-host rule. After correcting that fixture, bounded internal pagination was added so later observations were not hidden by the first page of earlier candidates. Positive parent and before/after assertions pass.

Tests use synthetic original records and mock/scripted providers only. Actual Qwen intent recognition and interpretation quality remain untested and require manual acceptance. No full suite or live provider request was run.

The outstanding 6.192 test `test_notebook_keeps_more_than_old_notes_and_observations` was rerun unchanged: **1 passed in 9.30 s**. Its earlier MemoryError did not recur in this run. The transcript loader and Windows settings were not changed; this does not prove immunity to future system memory pressure.

`git diff --check` passed. Source version is 6.193. The complete PowerShell block below parsed successfully but was not executed.

Changed implementation areas: new `assistant.py` and `assistant_io.py`; CLI mode/render integration; exact packet/answer/context workspace projections; empty-tool provider encoding and separate no-tool parity; progress phases; retained diagnostic entry/helper; focused tests, version and documentation allowlist. Acquisition/ingestion and original forensic storage are untouched.

## Windows acceptance — one copyable block

Reuse the existing regular Python environment, **C:\tmp\locard**, and already-running **CUDA** Qwen3-4B Q4_K_M server at 8080, alias `locard-local`, 32768 context. No restart, reinstall, model or KV/GPU configuration changes. The optional interactive command opens the same disposable synthetic case under a new approval. Automated questions include an explicit human-selected original record and negative indicator; no production fixture literals are used.

The diagnostic retains `conversation.json`, readable `conversation.txt`, `requests-and-timings.json`, `manual-scope.json`, progress, complete journal/workspace and two independent reconstructions. Infrastructure checks are distinct from natural-language intent quality and interpretation quality: inspect actual responses, benign alternatives and uncertainty yourself.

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
if ($LASTEXITCODE -ne 0 -or "$version" -notmatch 'Locard 6\.193\b') { throw "Expected 6.193; got $version" }
$version
$serverLogs = Read-Host 'Existing server log paths, separated by semicolons (blank if unavailable)'
$root = Join-Path $env:TEMP ('locard-6193-' + [guid]::NewGuid().ToString('N'))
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
        # Describe suspected reviewer.exe activity. Choose numbers or type questions.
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

All artifacts survive controlled failure. The ZIP archives closed snapshots of active logs, not open live handles; shared-read failure is recorded without stopping the server. Review artifacts before sharing. No real forensic case is required or accessed by this scenario.

## Deferred work

No comprehensive process-tree/network/persistence analysis, exhaustive intake, arbitrary commands/SQL, automatic semantic proof of prose, new autonomous engine, model changes or web interface. Generic hybrid queries beyond the registered services return unsupported/clarification; no unchecked model plan expands them. The initial assistant slice favors defensible recorded answers over invented semantic completion. The investigator remains responsible for interpreting uncertainty and deciding when to conclude.
