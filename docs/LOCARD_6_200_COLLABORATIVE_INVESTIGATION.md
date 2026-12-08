# Locard 6.200 — Collaborative investigation foundation

## Direction and implemented scope

The default `investigation chat` mode is now `assistant`: one human-directed service per turn, useful intermediate findings, then control returns to the investigator. `--mode exploratory` explicitly retains the existing autonomous engine. Existing preliminary/indicator flags belong to that explicit exploratory mode.

This extends `conversational_ai/assistant.py`; it is not a second conversation engine. It reuses `Session`, approval, pinned read-view workers, resource admission, journal-first workspace projection, search pagination, aliases, and provider adapters. Original forensic databases are not changed by these services.

| Path | Behavior |
|---|---|
| Broad natural question | Existing classifier selects discovery; `preliminary.prepare` runs bounded signal/behavior/overview services and hydrates selected originals. One interpretation request follows when originals exist. |
| Targeted natural question | Existing exact indicator mapping and worker searches; originals are hydrated before interpretation. Unsupported or ambiguous mappings request clarification. |
| Explicit literal process search | Existing deterministic search and substantive original display, without an added inference request. |
| Numbered action / `/select E#` | Bypasses classification. Selecting a record inspects it; selecting interpretation makes one no-tool request. |
| Interpretation | Uses bounded original pages, material qualifications and relevant active investigator context. No autonomous loop or model tool catalog. |
| Contextual statement | Classifier routes to context recording, not evidence search. `/context statement` bypasses classification entirely. |
| Correction | `/context replace AC# corrected statement`; natural correction works when exactly one relevant active context item is available. Otherwise the analyst selects the ID. |
| Time comparison | `/elapsed E1 E2`, or `/elapsed E1 /field E2 /field` for records containing different clocks. Natural elapsed-time intent uses the current pair, otherwise asks for selection. |
| Summary | Existing retained original findings, interpretations, unresolved questions, search coverage, plus active attributed analyst context. No summary inference is required. |

Executable process search semantics remain unchanged. Filename literals in supported extensions use explicit `object_basename` searches across authorized families, with existing candidate and 24-hour-window restrictions. A basename match is not object identity. URL, IP, Registry, process and other existing structured indicator filters keep their original semantics. Ambiguous full paths still need disambiguation; unsupported hash/domain mappings are not silently substituted.

## Contracts and authority

`assistant_collaboration.py` supplies small services, not orchestration. Existing `assistant-service-result-v1` gains question, completeness classification, context, derived observations and bound action descriptors.

| Information | Authority |
|---|---|
| Hydrated original field | Direct retained observation with exact EID, pointer, value, source IDs, provenance, timestamp meaning and truncation/redaction flags. Not automatically independently verified. |
| Existing explicit verification | Its original field-equality/reinspection meaning is preserved. Routine interpretation needs no extra model-directed verification call. |
| Matching records | Indicator matches; not automatically corroboration of the entire narrative. |
| `assistant-clock-difference-v1` | Deterministic decimal arithmetic on explicitly offset/UTC clocks, preserving original supports and source uncertainty. Not causality. |
| `assistant-explanation-v1` | Unverified AI interpretation and provisional question-status assessment, never a grounded forensic conclusion. |
| `assistant-analyst-context-v1` | Investigator assertion with original redacted-for-secrets text, attribution, selected-record subject (or session scope), journal identity, approved scope, contextual question and supersession link. Not evidence or authorization. |

The explanation envelope requests answer text, `answered`, `partially_answered`, `inconclusive`, or `unsupported_by_retained_evidence`, and an optional contextual question. Structural validation does **not** prove factual entailment. Invalid structured output cannot set a status/question; older free-prose responses remain explicitly unverified with inconclusive status. There is no retry, tool dispatch or provider fallback. Provider failure preserves the original deterministic result for the analyst.

Deterministic unsupported capabilities are separately labeled. Neither completed search pagination nor a model's “answered” status certifies case completeness. A recorded block does not establish successful payload execution; invocation does not establish completed effects; matching times/names do not establish causality.

## Context, persistence and follow-up

Context is appended to the existing authoritative journal, then projected transactionally into the existing indexed `notes` table. Corrections mark the previous projection row superseded and retain both statements/events. No case schema, workspace schema or migration is required. Reconstruction checks IDs, original subject, active supersession target and authorization scope. Historical journals remain readable; old grants do not authorize new execution.

Interpretation selects at most eight relevant active notes / 4,096 bytes from a bounded recent-note query. Superseded statements stay in history and are not active model context. Context never suppresses original findings or changes search authorization. The current selected EID supplies the subject; generic context has session scope. Natural-language classification remains fallible; the explicit context/correction controls are available without another inference.

Follow-up descriptors contain stable content-derived IDs, readable purpose, registered service, evidence binding and approved source/time/family scope. Existing numbered selections execute the saved deterministic action, not a model-generated tool request. Natural follow-ups use the existing bounded classifier. Models cannot expand scope through suggestions.

## Exact calculations

Time subtraction preserves up to nine fractional digits using decimal arithmetic and explicit offsets. Repeated equal clock values retain all their timestamp meanings and supporting pointers. Distinct clocks require a selection; missing values, unknown timezone, truncation, redaction or unsupported precision produce no calculated conclusion. Source metadata is still analyst supplied, clock skew is unknown, and differing timestamp semantics are displayed. This does not equate filesystem metadata with process execution.

Derived comparisons are journaled with their original supports. They are reusable as interpretation context only when the currently supplied originals contain the exact supporting values. General file-size comparisons, arbitrary timestamp-pair conversational resolution and causal correlation remain deferred.

## Compact requests and provider compatibility

`assistant-original-columns-v1` encodes repeated field keys/defaults once per page. Expansion is lossless, including absent-versus-null keys, Unicode values and qualifiers. `Workspace.prepared_briefing` expands the packet and recognizes it only if its digest matches an already prepared, approved original-result packet. Preparation alone is not disclosure; the existing durable provider-attempt event records possible exposure. A changed value, EID, scope or read view cannot gain authority through this encoding.

Collaborative interpretation omits the entire autonomous catalog and whole historical memory projection. It sends the current question, bounded original pages, relevant context, coverage and exact reusable calculations. Fresh originals retain their existing page/field limits and omission metadata. No underlying value is silently shortened by the new encoding.

Routine natural questions use one classifier plus one interpretation; explicit retrieval/context/summary actions need zero, and explicit interpretation needs one. The 1,000–2,000 input-token range is an efficiency target, not a new cap. Multi-record discovery, long values and extensive qualifications can exceed it. Existing token measurement, local template/tokenizer parity, disclosure and optional analyst resource limits still apply.

Local and OpenAI use identical forensic services. Existing loopback-only local transport, no cloud fallback, OpenAI Responses routing, `store=false`, reasoning configuration and provider binding checks are unchanged. No model/server/GPU configuration is altered.

## Diagnostics and limits

`assistant_turn_metrics` records routing/classification/service, operation count, newly retrieved/disclosed records, represented records/fields, returned original/derived counts, context inclusion, requests, reported token usage and unknown usage, bytes, inference/retrieval/active duration, question/action counts and substantive-result presence. It contains no original values. Full sensitive inputs remain in the existing private journal. Inference duration includes measurement/transport, not just generation. Metrics are not evidence of reasoning quality.

No comprehensive process tree, network attribution, process-to-file causality, generalized persistence correlation, automatic completion verdict, durable session-resume authorization, new web interface or autonomous redesign is implemented. Existing explicit exploratory capabilities remain available. Human review of actual local/cloud responses is pending.

## Validation

The retained `scripts/diagnose_collaborative.py` creates an unrelated disposable Browser/EVTX/MFT fixture: download, suspicious command, security block, ordinary administrative activity and unresolved causal links. It exercises the production Assistant, supervised read view, journal and workspace with scripted inference. It checks numbered bypass, contextual answer without search, correction history, exact time difference, selected-record follow-up, summary, original-file hash, worker exit and two independent equal reconstructions.

`tests/test_collaborative_investigation.py` additionally covers lossless compaction, exact nanoseconds/offsets, ambiguous/missing clocks, forged exposure bindings, stable actions and no whole-memory/tool-catalog transmission. Existing assistant, intake, continuity, preliminary, provider and admission regressions are run separately. Scripted token counts and prose do not establish real model quality. Final measured results are recorded below after focused validation.

## Offline Windows acceptance — no paid or installed-model inference

Run after committing/pushing this development change and with the existing regular Python dependencies installed. The block requires the existing checkout `C:\tmp\locard`, checks that it is clean, fast-forwards it, verifies the source version, runs focused synthetic tests and the retained diagnostic, retains failure outputs and verifies the report ZIP by SHA-256. It does not install dependencies, modify the model/server, or upload anything. Loopback mock-provider tests start their own synthetic endpoints only.

```powershell
Set-Location 'C:\tmp\locard'
$out = Join-Path $env:TEMP ('locard-6200-' + [Guid]::NewGuid().ToString('N'))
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
    if ($version.exitCode -ne 0 -or (Get-Content (Join-Path $out 'version.txt') -Raw) -notmatch '\b6\.200\b') { throw 'Expected source version 6.200.' }
    $results += Run-Check 'focused-tests' 'python' @('-m','pytest','tests/test_collaborative_investigation.py','tests/test_assistant_mode.py','tests/test_assistant_intake.py','tests/test_assistant_continuity.py','tests/test_preliminary_investigation.py','tests/test_conversational_ai.py','tests/test_conversational_provider.py','tests/test_local_context.py','tests/test_local_parity_bootstrap.py','-q','--tb=short','-p','no:cacheprovider','--basetemp',(Join-Path $out 'test-temp'))
    $results += Run-Check 'synthetic-collaboration' 'python' @('scripts\diagnose_collaborative.py','--output',(Join-Path $out 'synthetic'))
    foreach ($name in @('report.json','conversation.txt')) {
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

Only top-level reports are archived; synthetic databases/journals remain in the diagnostic directory. On a failed diagnostic, inspect the retained synthetic journal there. No private case path is used by this block.

## Later live acceptance — explicitly analyst initiated

Use a fresh session, select the intended case, and retain the same source/time scope across provider comparisons. These commands are **not** part of automated validation. The case path, source ID and dates are prompted rather than fabricated.

OpenAI (this can make paid requests and disclose approved evidence):

```powershell
Set-Location 'C:\tmp\locard'
python locard.py --version
if (-not $env:OPENAI_API_KEY) { throw 'Set OPENAI_API_KEY securely in this process first; do not paste it into logs.' }
$env:LOCARD_OPENAI_REASONING_EFFORT = 'high'
python locard.py ai provider openai --model gpt-6.2-sol --acknowledge-cloud
$casePath = Read-Host 'Existing case.db path'
$sourceId = Read-Host 'Approved source ID'
$start = Read-Host 'Inclusive approved timestamp with UTC/offset'
$end = Read-Host 'Exclusive approved timestamp with UTC/offset'
python locard.py --db $casePath investigation chat --mode assistant --source $sourceId --start $start --end $end
```

Existing Qwen3.5-4B server (no server/model changes):

```powershell
Set-Location 'C:\tmp\locard'
python locard.py --version
$casePath = Read-Host 'Existing case.db path'
$sourceId = Read-Host 'Approved source ID'
$start = Read-Host 'Inclusive approved timestamp with UTC/offset'
$end = Read-Host 'Exclusive approved timestamp with UTC/offset'
$modelAlias = Read-Host 'Exact existing Qwen3.5-4B server model alias'
$contextTokens = [int](Read-Host 'Existing per-sequence server context token allocation')
python locard.py --db $casePath investigation chat --mode assistant --source $sourceId --start $start --end $end --local-endpoint 'http://127.0.0.1:8080' --local-model $modelAlias --local-context $contextTokens
```

At intake ask a broad question, approve only the displayed scope/provider, inspect the initial findings, select a displayed record, ask what its command means, answer any relevant context question, correct it using its AC ID if necessary, request a comparison and ask what remains unproven. `/summary`, `/details`, `/actions`, `/status` and `/exit` remain available. A successful turn returns to `Analyst>`; it must not launch an autonomous follow-up.

The session path is printed on exit: `case.db.conversations/<session_id>/`. Retain `manifest.json` and `events.jsonl` privately. For provider-free integrity/reconstruction, use a **new** output directory:

```powershell
$transcript = Read-Host 'Readable completed conversation session directory'
$replay = Join-Path $env:TEMP ('locard-replay-' + [Guid]::NewGuid().ToString('N'))
python scripts/diagnose_investigative_memory.py --reconstruct $transcript --output $replay
```

Reconstruction is read-only with respect to the original journal and does not resume authorization. Live model interpretation quality and usefulness require analyst review; no such acceptance is claimed here.

## Recorded development results — December 7, 2026

- Source version: **6.200**, starting from committed 6.199 (`7f51602`); changes remain uncommitted.
- Initial new service tests: **13 passed in 41.24 seconds**.
- Assistant/intake/continuity/preliminary collection: **73 passed, 3 stale expectations failed in 237.56 seconds**. The mock request counts and missing mock interpretation response were updated for the intentional extra interpretation steps; their regression reruns passed.
- Expanded provider/admission/authorization/exploratory collection: **104 passed, 1 stale default-mode expectation failed in 225.21 seconds**. The autonomous CLI test now explicitly selects exploratory mode, retaining its original assertions.
- Final targeted collection: **22 passed in 42.59 seconds**, including every new collaboration test, exact compact encoding, context correction/resolution, synthetic end-to-end replay, the corrected exploratory CLI test, and the local no-tools mock transport.
- These collections overlap; the counts are not a unique-test total. No known focused failure remains.
- An earlier out-of-sandbox run encountered Windows temporary-directory access errors during test setup; a fresh workspace-local `--basetemp` resolved the environment issue. No permissions were changed.
- Retained synthetic conversation: 11 turns, zero to two inference requests per turn, exact 120-second clock difference, unchanged evidence SHA-256, confirmed controlled-worker exit, and two equal provider-free reconstructions. Interpretation prose and reported token counts are scripted fixtures, not live quality measurements.
- Measured serialized requests in the final synthetic conversation: classification approximately 3.1–3.3 KB; selected-record interpretation approximately 4.6–5.4 KB; four-record initial interpretation approximately 13 KB. The available offline encoder used the explicitly labeled conservative byte/token fallback. **The 1,000–2,000 actual input-token target is not demonstrated**; verify reported usage during later live acceptance.
- All four PowerShell blocks passed syntax parsing, and the live CLI forms parsed without execution or case access. `locard.py --version` returned 6.200 with an isolated synthetic audit profile. The default sandbox profile initially reported degraded audit storage; no audit bypass or production configuration change was made.
- `git diff --check` passed. No full suite, installed-model request, paid request, private evidence access, commit or push occurred.

Manual acceptance is pending. Review live response relevance, citation accuracy, qualified execution answers, contextual questions and token usage separately from these infrastructure checks.
