# Locard 6.199 — Local context admission and parity bootstrap

Date: 2026-12-06. Starting revision `edb720a695b72c826145bebf7009f49927361bc1`, version 6.198; working version 6.199. No private evidence, actual model, GPU configuration or paid provider was accessed. The live measurements below were supplied by the analyst, not independently recovered from the private transcript.

## Confirmed failure

The actual model was **Qwen3.5-4B**, `Qwen_Qwen3.5-4B-Q4_K_M.gguf`, alias `locard-local`, served at loopback port 8080 by the CUDA llama-server executable. Configured context 32,768, output reservation 2,048, one slot, provider deadline 600 seconds, requested GPU layers 99, KV offloading disabled.

The supplied session `1e5f573ade054cf09c01ebc29b44d849` spent 297.919 seconds active, with 271.366 seconds in its single successful inference. Usage: 5,826 input and 566 output tokens. One valid forensic operation retrieved four records, but **none were dispatched to a second inference**. Thirteen auxiliary requests consumed 246,756 bytes and 4.772 measurement seconds. There was no final answer.

`conversational_ai/local_context.py:ContextMeter.measure/observe` required separate observed usage parity for `initial`, `tools` and `no_tools` families. Initial parity was exact. The first tool-bearing candidate measured 10,190 tokens but contained 35,548 serialized bytes. Without independent tools-family parity it fell back to treating each byte as a token: a negative remaining allowance despite approximately 20,498 measured spare tokens. Consolidation reduced it to 9,461 measured tokens/33,499 bytes and still failed fallback admission. `Session.local_messages` then reported `CONTEXT_CAPACITY`. This was application admission, not a provider context rejection or demonstrated model inability.

## Correction

The release uses **provisional measured admission**, not automatic inference bootstrapping. No hidden model request or synthetic investigation is added.

1. Keep conservative byte fallback until supported `/props`, `/apply-template` and `/tokenize` responses are validated.
2. The harmless template probe must retain system/user/result sentinels, the tool catalog names, and a unique tool-argument sentinel. It is rendered/tokenized only, never executed.
3. Require exact observed **initial-family** input usage parity before provisional admission of a tool-bearing request.
4. Bind that prerequisite to the same session, server-properties hash, model/endpoint/configuration, adapted tool catalog, tool choice, output reservation and versioned local request representation.
5. Measure the actual tool-bearing request through the server template/tokenizer. For provisional admission reserve **2,048 framing tokens plus 20% of measured input**, in addition to the requested output allowance. Independently enforce configured/server context and request-byte limits.
6. Label it `template_tokenizer_provisional` / `provisional_initial_parity`. It is not exact tools parity. The reserve is a conservative engineering allowance for representation disagreement, not a calibrated guarantee or a claim about model reasoning.
7. Compare actual reported input usage after the authorized request. Exact equality establishes tools-family parity; later compatible requests use the existing 32-token framing reserve. Any observed disagreement clears parity and disables measured admission for that session, retaining conservative fallback. Missing usage does not establish parity.

This breaks the circular dependency while leaving the provider's own context enforcement intact. For the supplied 10,190-token candidate, provisional reserve would be 4,086 tokens; with 2,048 output, 16,444 tokens remain. This is arithmetic against supplied measurements, not a replay of the private request.

`ContextMeter.receipt` remains exact-request-bound and single-use through `local.dispatch`. Changing model, template/properties, catalog, choice or output reservation invalidates incompatible parity. A stale measurement cannot validate a new identity. State is not persisted across sessions. Unsupported/malformed endpoints retain fallback; a fresh session is needed after a disabled measurement route. Server properties are a compatibility identity, **not** attestation of a process PID, loaded GGUF bytes or GPU execution. Restarting a server with indistinguishable properties is not independently detectable; the actual request is still freshly rendered/tokenized.

`service.py` and `assistant_io.py` recognize the provisional method for explicit token-budget reservation, including its uncertainty allowance. Human-led no-tool interpretation retains its own family. Cloud admission, six artifact families, canonical arguments, pinned read views, current-field verification and investigative memory are unchanged. Auxiliary receipts and synthetic diagnostic replies never create original-field exposure or verification authority.

## Independent limits and payload review

No configured context, GPU setting, inference deadline or provider fallback changed. Local HTTP remains capped at 512 KiB, worker IPC at its existing 600 KiB, rendered/tokenizer results remain bounded, and optional analyst budgets still apply. Auxiliary calls retain their 30-second aggregate measurement bound and pre-dispatch audit/byte charging. Cancellation propagates through existing supervised clients; local server-side computation cleanup is not proved merely by client termination.

Current measurements of the unchanged catalog: canonical compact JSON **13,724 bytes**, adapted local catalog **15,046 bytes**, empty local envelope plus catalog **15,242 bytes**. System/scope/current question explain the remaining mandatory-envelope bytes. The local adapter intentionally converts grammar-unsupported numeric/string/array constraints into descriptions while canonical validation still enforces them. Its additional 1,322 bytes are largely constraint explanations, not gratuitous transport metadata. No schema or catalog reduction was justified in this narrow correction. Future description compression or tool-subset selection needs separate semantic and grammar acceptance; tools must not disappear merely to save bytes.

## Artifact availability

`worker.py:serve` calls `progress.py:availability` during `chat_init`, with a **shared two-second deadline**. The latter probes authorized families/sources sequentially with existing time-scoped `EvidenceQueries.search(limit=1, exact_count=False)` and a SQLite progress handler. A slow first probe can consume the budget, leaving later families unknown. That explains how Browser may be measured while other families remain unmeasured. Later EVTX retrieval is not contradictory evidence of an initialization failure.

The exact elapsed per-family probe in the private run is not available. Source-wide cached counts cannot establish availability inside the approved source/time window. No new full scan, longer startup delay or replacement of unknown with absent was introduced. Completed later queries and their coverage remain available in the action ledger. Initial availability is a bounded snapshot, not exhaustive inventory or a negative forensic finding.

## Offline proof and remaining live acceptance

The new synthetic mismatch fixture uses no Case 14 identifiers. The mock protocol diagnostic measured:

| Request | Bytes | Measured tokens | Admission | Reserve | Remaining |
|---|---:|---:|---|---:|---:|
| Initial | 15,601 | 4,079 | Conservative fallback, then exact usage parity | 2,048 | 13,071 fallback |
| First tool-bearing | 38,000 | 9,685 | Provisional measured admission | 3,985 | 17,050 |

The second request exceeds byte-as-token fallback but fits the measured envelope. Both mock usage comparisons were zero. Two native synthetic requests were made to the disposable mock endpoint; no actual model was contacted. Observed mock inference/transport times were approximately 0.394 and 0.280 seconds; they are **not** model performance measurements.

`tests/test_local_parity_bootstrap.py` tests initial parity, first-tools provisional receipt/dispatch, actual tools parity, identity invalidation, stale receipts, byte and token overflow, missing argument rendering, and disagreement. Existing local tests exercise unsupported endpoints, cancellation, audit refusal, worker cleanup, native tool pairing, grammar, tokenizer parity and auxiliary non-authority. Cloud/resource, assistant and persistent-memory regressions remain included. Full regression suite was not run.

## Copy/paste Windows acceptance

Run after the analyst commits/pushes the development change. This uses regular `python` in `C:\tmp\locard`. The default path runs only offline/mocked tests. **Answering YES explicitly authorizes up to two real local synthetic inference requests**; these contain no forensic evidence, execute no tools and contact no paid provider. They do not restart the server or alter configuration. The compatibility observations from this separate diagnostic do not seed a later investigation session.

Native stderr is collected with `ErrorActionPreference=Continue` temporarily, so normal Git progress on Windows PowerShell does not falsely abort the block. Exit codes still determine failure. Logs remain on disk even after failed checks.

```powershell
$ErrorActionPreference = 'Stop'
Set-Location 'C:\tmp\locard'
$out = Join-Path $env:TEMP ('locard-6199-' + [Guid]::NewGuid().ToString('N'))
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
$pull = Run-Check 'git-pull' 'git' @('pull','--ff-only')
$results += $pull
if ($pull.exitCode -eq 0) {
    $version = Run-Check 'version' 'python' @('locard.py','--version')
    $results += $version
    $correct = $version.exitCode -eq 0 -and ((Get-Content -LiteralPath (Join-Path $out 'version.txt') -Raw) -match '\b6\.199\b')
    if ($correct) {
        $results += Run-Check 'focused-tests' 'python' @('-m','pytest','tests/test_local_parity_bootstrap.py','tests/test_local_context.py','tests/test_local_grammar.py','tests/test_local_conversation.py','tests/test_assistant_continuity.py','tests/test_resource_fairness.py','tests/test_effective_investigative_memory.py','-q','--tb=short','-p','no:cacheprovider','--basetemp',(Join-Path $out 'test-temp'))
        $results += Run-Check 'mock-parity' 'python' @('scripts\diagnose_local_parity.py')
        if (-not ($results | Where-Object exitCode -ne 0)) {
            $permit = Read-Host 'Type YES to run TWO harmless inference requests against the existing local server; anything else skips'
            if ($permit -ceq 'YES') {
                $results += Run-Check 'actual-local-parity' 'python' @('scripts\diagnose_local_parity.py','--live','--endpoint','http://127.0.0.1:8080','--model','locard-local','--context','32768','--output-tokens','2048','--timeout','600')
            }
        }
    } else { $results += [pscustomobject]@{check='expected-version-6.199';exitCode=1} }
}
try {
    Get-CimInstance Win32_Process -Filter "Name = 'llama-server.exe'" |
        Select-Object Name,ProcessId,ExecutablePath | ConvertTo-Json |
        Set-Content -LiteralPath (Join-Path $out 'server-process.json') -Encoding utf8
} catch { ($_ | Out-String) | Set-Content -LiteralPath (Join-Path $out 'server-process-error.txt') }
if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) {
    $results += Run-Check 'gpu-snapshot' 'nvidia-smi' @('--query-gpu=name,memory.used,memory.total,utilization.gpu,pstate,power.draw','--format=csv')
}
$results += Run-Check 'diff-check' 'git' @('diff','--check')
$results += Run-Check 'git-head' 'git' @('rev-parse','HEAD')
$results | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $out 'results.json') -Encoding utf8
$archive = $out + '.zip'
Compress-Archive -LiteralPath @(Get-ChildItem -LiteralPath $out -File | ForEach-Object FullName) -DestinationPath $archive
if (-not (Test-Path -LiteralPath $archive) -or (Get-Item -LiteralPath $archive).Length -eq 0) { throw 'ZIP creation failed; retained outputs remain in the diagnostic directory.' }
Write-Host ('Archive: ' + $archive)
Write-Host ('Retained outputs and synthetic scratch data: ' + $out)
if ($results | Where-Object exitCode -ne 0) { Write-Warning 'Review failed checks before live case acceptance.' }
```

No credentials or full command lines are automatically archived. The archive contains top-level diagnostics, not synthetic scratch databases or case evidence. Optional local diagnostic JSON includes parity decisions, usage, compatibility hashes and inference/measurement durations. No original server startup log is copied automatically.

## Provider-free GPU and startup inspection

A post-inference snapshot showing P8, 0% utilization and 243 MiB allocated does **not** prove CPU-only inference. Windows process reporting, a stopped server and idle sampling can affect that view. Inspect the existing server's startup console/log for the loaded model name, CUDA backend/device, actual offloaded layers and buffers. Requested `-ngl 99` is not proof those layers were offloaded. Do not restart it merely to collect a new log.

To inspect only recognized non-secret startup switches from the running process, without executing inference:

```powershell
$servers = Get-CimInstance Win32_Process -Filter "Name = 'llama-server.exe'"
foreach ($server in $servers) {
    Write-Host ('PID ' + $server.ProcessId + ' executable ' + $server.ExecutablePath)
    [regex]::Matches($server.CommandLine, '(?i)(?:^|\s)(?:--model|-m|--ctx-size|-c|--parallel|-np|--n-gpu-layers|-ngl|--alias|--host|--port)\s+(?:"[^"]*"|[^\s]+)|(?:^|\s)--no-kv-offload(?:\s|$)') |
        ForEach-Object { $_.Value.Trim() }
}
$log = Read-Host 'Optional existing startup log path; blank skips'
if ($log) {
    Select-String -LiteralPath $log -Pattern 'offloaded \d+','CUDA\d+.*buffer','n_ctx\s*=','n_gpu_layers\s*=','prompt eval time','eval time\s*=','prompt time\s*=','predicted time\s*=' |
        ForEach-Object Line
}
```

Server prompt-evaluation and generation times should be reported separately if the existing log exposes them. The normalized conversational response currently retains token usage but drops raw vendor `timings`; this release does not expand that shared response contract just for diagnostics. Report unavailable timings as unknown. Never substitute total request duration for pure generation time.

## Separate Case 14 repeat: analyst only

After offline and optional local compatibility acceptance, keep the same loaded Qwen3.5-4B model, server configuration, original question, source selection and source/time window. Do not add known indicators. Cancel if the authorization screen differs. The original question and exact source IDs were not supplied here and are not fabricated.

```powershell
Set-Location 'C:\tmp\locard'
python locard.py --version
$case = Join-Path $env:LOCALAPPDATA 'Locard\cases\14\case.db'
python locard.py --db $case investigation chat --mode exploratory --local-endpoint 'http://127.0.0.1:8080' --local-model 'locard-local' --local-context 32768 --output-tokens 2048 --provider-seconds 600 --start '2026-09-30T05:00:00Z' --end '2026-10-01T05:00:00Z'
```

A successful compatibility test is not proof of investigative reasoning quality. Live acceptance should confirm actual forensic results reach the second inference, tools-family parity is reported honestly, and the investigator can cancel with completed state retained. No cloud fallback is permitted.

## Validation record

- Initial parity/context/assistant/cloud-resource/progress collection: **60 passed in 51.68 seconds**.
- Final local parity/context/grammar/protocol and 6.198 memory collection: **85 passed**, with one pre-existing synthetic 28 KB memory-envelope failure (76.96 seconds). The same failure reproduced with the committed 6.198 context meter (16.20 seconds): tools parity was verified; the independent byte limit rejected retained notes plus the latest exchange.
- The memory-recovery fixture now explicitly allocates 40 KB, retaining its original assertions for memory recovery, sequential tool use, actual request accounting, consolidation, evidence integrity and wire-size enforcement. Dedicated small-envelope/overflow rejection tests remain unchanged. This is a test-fixture allowance, not a production context or byte-limit increase.
- The default `diagnose_local_parity.py` mock completed two harmless requests and exact usage comparisons; no installed model was invoked.
- All three documented PowerShell blocks passed syntax parsing. The Case 14 command was parsed against the real CLI without dispatch or case access.
- `git diff --check` passes; source version is 6.199. No full suite, commit or push.

Final corrected memory fixture and parity-bootstrap regression rerun: **11 passed in 94.20 seconds**. No known failing focused test remains. The broad collections and targeted rerun overlap; their counts are not a unique-test total.
