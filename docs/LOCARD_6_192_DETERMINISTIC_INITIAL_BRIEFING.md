# Locard 6.192 — Deterministic preliminary investigation and initial AI briefing

## Status and motivation

Implementation for manual acceptance, November 27, 2026. Started from a clean 6.191 checkout. `pyproject.toml` is the sole version authority and now declares 6.192. No full suite, live model requests, real case access, commit or push.

The analyst-reported 6.191 Qwen synthetic run completed with ten requests, nine model-selected operations (six successful, three failed), eight registered records and 96 original-field references, but no explicit original inspection, independent verification or memory retrieval. Inference/transport consumed 745.5385 of 756.5484 active seconds; reported tokens were 107,344 input and 1,141 output. The supplied journal analysis says those fields were the first twelve metadata scalars and none of the ten requests contained the recorded process executable. These are supplied acceptance observations, not a fresh inspection of that live transcript. Qwen cannot be judged as having misinterpreted command lines it never received.

Source confirms `Tools._execute` search hydration calls `page(record,0,12)`. Ordinary search and pagination remain unchanged. New preparation selects semantic original fields before reasoning. All ten conversational tools remain available afterwards.

## Architecture and reuse

`conversational_ai/preliminary.py` is provider/UI-independent application orchestration. `Session.submit` invokes it only when explicitly requested. It reuses:

* Session authorization, admission, cancellation, checkpoints, private journal and pinned `ChatWorker`.
* `Tools` scoped adapters, `detections.discovery.Discovery`, `detections.execution.discover` and its read-view population cache.
* Existing original retrieval, scalar paging/redaction, exact-value verification and provider disclosure projections.
* Existing token measurement, parity checks, output reservations, context consolidation and transport adapters.

Historical `assessment_discovery.py` / `briefing_discovery.py` provide saved assessment planning and bounded timestamp/indicator routes, but their separate lifecycle is not grafted onto this conversational worker. Current scoped adapters provide the applicable existing primitives without a second query engine or authority.

Sequence:

`analyst intake → authorized deterministic discovery → candidate selection → original hydration → journaled briefing → existing measured provider request → ordinary conversational tools`

No preliminary AI call, synthetic assistant tool call or orphan tool-result message is generated.

## Explicit intake and modes

Application interface:

```python
session.submit(question, preliminary={
    "mode": "exploratory",  # or directed
    "indicators": [],
    "assertions": [],
    "hypotheses": [],
    "constraints": []
})
```

`investigator-intake-v1` preserves the analyst question, approved source/time/family/temporal scope, mode and supplied assertion provenance. Assertions, hypotheses and constraints are bounded lists (eight entries, 512 UTF-8 bytes each). They remain unverified context, not executable rules or expanded permission. Technical narrowing must be expressed in authorization or supported structured indicators. No natural-language intent/indicator extraction was added. Existing credential redaction applies; an indicator altered by credential redaction is rejected rather than silently used as a different literal.

At most eight indicators, each exactly `{artifact,type,value,provenance}`. Supported types: `process`, `path`, `ip`, `username`, `hostname`, `registry_key`, `url`, `evtx_text`, `object_basename`. Values use existing canonical search constraints; provenance is bounded analyst text. Directed mode requires at least one supported indicator. Unsupported combinations/windows fail through existing adapters; there is no fallback to broader searches. Existing normalized process/path semantics, literal EventData matching, URL semantics and basename candidate semantics are preserved. A match neither establishes maliciousness nor corroborates a complete hypothesis.

Ordinary `submit(question)` remains tool-first. `intent="narrow"` and `intent="inventory"` remain available without preparation. Explicit preparation overrides initial intent to exploratory broad or directed narrow for the existing completion assessment; later analyst turns do not automatically prepare again.

Interactive shell examples (replace placeholders with approved synthetic scope):

```text
investigation chat --preliminary exploratory --source <source-id> --start <inclusive-ISO-time> --end <exclusive-ISO-time>
investigation chat --preliminary directed --indicator '{"artifact":"evtx","type":"process","value":"example.exe","provenance":"Analyst supplied"}' --source <source-id> --start <inclusive-ISO-time> --end <exclusive-ISO-time>
```

For local use add the existing `--local-endpoint`, `--local-model` and `--local-context` options. The authorization screen explicitly identifies preparation and shared resource budgets. No extra routine per-record approvals are added.

## Discovery, selection and original fields

Known unavailable families are skipped; unknown remains unknown and may receive bounded discovery. Each approved source is handled explicitly. Exploratory mode uses applicable security signals, execution behavior, process/browser/Prefetch overviews and bounded Registry/MFT searches. There is no mandatory all-family matrix or suspicious-result requirement. Directed mode uses supported existing searches only.

Each discovery returns a small candidate page (three); the complete underlying evaluation and presentation coverage remain distinct. Execution discovery retains its own category diversity and population cache. Candidate selection is stable round-robin across returned service/source pools, with duplicate EIDs removed. Four original records are hydrated for initial presentation; additional returned/omitted candidates remain in evidence/actions memory. These are explicit initial-presentation bounds, not total investigation quotas. No artifact family, event ID, filename, executable or verdict is hardcoded into candidate ranking.

Private worker operation `preliminary_original` is application-only, **not an eleventh model tool**. It validates existing show-evidence arguments and uses the same authorized original retrieval. It examines up to 10,000 existing scalar positions and selects up to twelve fields by registered presentation categories: command, process, timestamp, recorded identity, artifact detail and EventData. This is field selection, not factual inference. Whole EventData ordinal/name/value bundles and available EVTX provider/channel/event-ID context are selected atomically. Original pointers/values, timestamp meanings, redaction and truncation flags are preserved. Ordinary `show_evidence` pagination remains available for omitted fields.

The existing 1,024-byte per-string disclosure bound remains. Result pressure removes complete selection units, never converts a truncated value into a complete one. Original-file provenance accompanies each page separately from factual observations. Selection does not confer relevance, completeness, causality or verification authority. Unsupported/absent fields are not fabricated.

## Briefing, disclosure and persistence

`preliminary-investigation-briefing-v1` includes intake, exact read-view digest binding, availability, performed searches with numeric coverage/continuations, category summaries, exact original worker pages, selection/omission counts and limitations. Chronology references order only normalized disclosed timestamps while retaining their meanings; unknown clocks, skew, temporal proximity and missing times do not establish causality/execution. No unsupported corroboration, contradiction or causal conclusion is generated.

Preparation journals intake, origin-marked tool attempts/results/failures, cache computation, selection, briefing and first dispatch. Partial interruption is explicit. `events.jsonl` remains authoritative and workspace schema remains version 1; new projections use existing tables and metadata. Full operation results and omitted candidates remain local, even when the automatic briefing is reduced. Structured intake is retained in the journal; original narrative and search/hydration actions remain accessible through existing memory views. No restart authorization is created.

The provider receives an ordinary user message with a fixed briefing prefix and untrusted-data qualification. Workspace replay accepts its disclosure only if the complete briefing digest was previously journaled, its read-view/scope match, and every original page digest matches a retained worker result. It then projects the same existing field exposures as native tool results. These internal projection steps do not generate provider tool messages. Prepared-but-unsent pages do not gain field exposure.

A parent verification membership check additionally requires an actually dispatched, complete, non-redacted original field before the existing worker independently checks its value and meaning. Thus guessing a field hydrated but omitted from the briefing does not grant verification. No automatic verification or promoted model interpretation is introduced. Replay is provider-free and does not reopen the case.

## Resource/context behavior

Preparation charges the same optional operation, record and active-time budgets. Worker containment, query cancellation, source/time checks and read-view integrity remain active. Preliminary operation/success/failure/hydration/time counters are separate from model-selected operation counters; no deterministic work counts as inference. Cancellation during preparation does not manufacture an uncertain provider request. Partial results survive; unsafe read-view loss prevents subsequent dispatch.

The initial presentation cap is at most 16,000 serialized UTF-8 bytes and one-third of the existing request-byte ceiling. Metadata is reduced before whole original pages. First-request automatic workspace context is compact because the briefing already supplies availability/coverage/fields. Exact provider request measurement still includes system, scope, analyst text, all ten tools, briefing, workspace and output reserve. No byte/token equivalence or parity bypass is introduced.

Measured context failure reduces whole pages and journals the replacement. If even one usable page cannot fit, no metadata-only substitute is silently dispatched: CONTEXT_CAPACITY preserves local findings. Empty scopes can legitimately produce an empty, explicitly limited briefing. After first dispatch, normal workspace projection and whole-exchange consolidation resume; the briefing is not duplicated in workspace context. Auxiliary tokenizer disclosure remains charged separately and confers no verification authority.

## Diagnostics and validation

`diagnose_local_provider.py --synthetic-investigation --preliminary` uses the existing eight-record fixture. Tool-first comparison remains available by omitting `--preliminary`. It retains `initial-briefing.json`, the complete journal/workspace, operation trace, first-request presence/categories, actual provider-reported first input usage (unknown if absent), timing and existing integrity/cleanup checks. The diagnostic-only executable-presence check refers to its own fixture; production selection contains no such literal.

Mock local transport result: six preliminary operations, three original hydrations, one inference, zero model-selected operations, original case unchanged and worker closure confirmed. First request included the recorded executable/command with six semantic categories. Serialized request: 26,972 bytes; mock tokenizer-reported input: 6,927 units; deterministic preparation: 0.484 seconds. These are fixture measurements, **not Qwen tokens or live reasoning-quality evidence**. Initial development testing exposed a real fallback-capacity failure; duplicate metadata was reduced without increasing limits or weakening parity.

Focused validation (2026-11-27, uncommitted 6.192 working tree):

- New preliminary tests: 20 passed, 1 deselected in 36.63 s; the separately executed local mock test passed in 9.08 s. These 21 tests cover preparation, exact original-field exposure, verification eligibility, deterministic reconstruction, availability, directed intake, budgets, cancellation, journal failure, context reduction and native-tool compatibility.
- Local context and grammar regressions: 42 passed in 12.64 s.
- Conversational provider regressions: 18 passed in 6.10 s.
- Local conversational protocol and core conversational regressions: 55 passed in 121.87 s, including memory recovery, cancellation, child containment and tool-first compatibility.
- Final `git diff --check`: passed. Version read from `pyproject.toml`: 6.192. PowerShell acceptance block parsed successfully; it was not executed.
- Earlier focused presentation/feedback/progress/examination run: 83 passed and one test-fixture failure (missing fake profile attribute). That fixture was corrected and the preliminary tests above rerun successfully.
- Expanded resource-safety run was interrupted by MemoryError after 38 passes and two failures; the three affected isolated checks subsequently passed (3 passed in 16.72 s). A separate memory/resource subset had 17 passes and one failure in 107.61 s.
- The remaining existing notebook-capacity test could not complete: an isolated attempt failed with MemoryError in `investigation_ai/transcript.py::load`, allocating `read(256 MiB + 1)` for a small synthetic journal. Windows reported approximately 1.26 GiB available commit/page-file capacity at inspection. This is an unresolved environment/resource validation limit, not a passed safety check. The loader and test were left unchanged; no Windows settings or unrelated processes were changed.

These counts describe separate runs and must not be added as unique-test totals. No full suite or live model request was run.

## Manual GPU acceptance

Reuse the existing regular Python, test checkout C:\tmp\locard and running Qwen3-4B Q4_K_M Vulkan server (`-ngl 99`, `--no-kv-offload`, 32,768 context, one slot, Jinja, alias locard-local). Do not restart/tune/download/install. After your development commit/push:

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
if ($LASTEXITCODE -ne 0 -or "$version" -notmatch 'Locard 6\.192\b') { throw "Expected 6.192; got $version" }
$version
$serverLogs = Read-Host 'Existing server log paths, separated by semicolons (blank if unavailable)'
$root = Join-Path $env:TEMP ('locard-6192-' + [guid]::NewGuid().ToString('N'))
$run = Join-Path $root 'completed-run'
$stage = Join-Path $root 'archive-staging'
New-Item -ItemType Directory -Path $run,$stage | Out-Null
try {
    $version | Set-Content -LiteralPath (Join-Path $run 'version.txt') -Encoding utf8
    git rev-parse HEAD | Set-Content -LiteralPath (Join-Path $run 'revision.txt') -Encoding utf8
    # Progress remains visible on stderr and is also retained privately by Python.
    $ErrorActionPreference = 'Continue'
    & $python scripts\diagnose_local_provider.py --endpoint http://127.0.0.1:8080 --model locard-local --context 32768 --timeout 600 --synthetic-investigation --preliminary --output-tokens 2048 --diagnostic-requests 12 --progress --output-dir (Join-Path $run 'synthetic') | Set-Content -LiteralPath (Join-Path $run 'stdout.json') -Encoding utf8
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    "Synthetic exit: $code" | Set-Content -LiteralPath (Join-Path $run 'exit-code.txt') -Encoding utf8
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

The ZIP includes closed snapshots of active logs, not the live log handles. Shared-read failures are recorded without stopping the server; artifacts remain after controlled failure. Review sensitive output before sharing. The synthetic harness may still return diagnostic exit 1 for unexercised verification/memory capabilities; inspect those separately from preparation and conversational termination.

Compare time to first inference, preparation time, requests, actual tokenizer/provider usage, transport duration, original commands disclosed, subsequent useful follow-ups and justified independent verification. Do not equate fewer requests, API-navigation success or increased operation counts with forensic reasoning quality. Assess whether Qwen considers benign alternatives and reports scope/coverage honestly.

## Limits and deferred capabilities

This is bounded preliminary discovery, not deterministic case solving. It does not interpret arbitrary narrative, enforce prose constraints, infer causal relationships, establish contradictions from absent records, search unknown indicators, perform autonomous scope expansion or require a rigid subsequent workflow. Field preferences are generic supported semantics, not complete domain coverage. Some artifact-specific fields need later ordinary inspection. More than four candidate originals and discovery continuations remain locally recoverable. Exact matches, normalized matches, heuristic groups and temporal relations retain their existing distinctions. Source metadata remains unverified where applicable.

No actual local model reasoning acceptance or real-case test was performed. No model/GPU/provider change, new dependency, database redesign, automatic argument repair, relaxed verification, multi-agent system or automatic semantic validation of final prose is included. No commit/push.
