# Locard 6.197 — Resource management and model fairness

Review started December 3, 2026, at clean 6.196 commit `5a62e6a`. This inventory precedes production edits. Paths below are repository-relative. A = mandatory authority/security, B = technical/engineering safety, C = optional investigator budget, D = recoverable presentation/policy. Engineering ceilings are not provider limits. Undocumented historical rationales are unknown; proposed safety rationales are explicitly assessments, not historical claims.

## Source-grounded restriction inventory (baseline and disposition)

All rows apply to both providers unless noted. Retained limits below are unchanged; corrections and test evidence are recorded later. No ingestion/parser restrictions are changed.

| Source / symbol | Effective baseline, units, configuration | Category, rationale and scope | Exceeded / recovery / disposition |
|---|---|---|---|
| `contracts.authorize/check`, `Session.admit` | Six families, <=8 explicit sources, pinned file identity, [start,end), provider/model binding | A; immutable approval and read-only authority | Fail closed; new authorization for expanded scope; retain |
| `tools.Tools`, worker read view | Known IDs, exact scalar pointers/values, timestamp meanings; truncated/redacted fields ineligible | A; no prose authority | Reject unsupported verification; retain both worker and actual-dispatch workspace checks |
| `session_recording.require`, `Session.event`, `Transcript.append` | Mandatory durable intent/results, private storage | A; audit and credentials | Audit failure stops execution; no bypass; retain |
| `contracts.DEFAULTS/BUDGETS` | Active seconds, requests, operations, tokens, records, disclosure bytes = None | C; no default cumulative quota; CLI `--max-*` | Explicit budget exhaustion pauses; missing usage blocks finite token-budget continuation; retain |
| `resources.model_capacity` | Bundled metadata else 131072 input /8192 output tokens; cloud | B; unknown fallback not verified provider capability | Add documented GPT-6.2 Sol capabilities; retain explicit fallback |
| `resources.request_capacity` | min(request bytes,input-output-2048) compared to bytes; cloud | D defect: units conflated | Replace with independent byte/token admission |
| `contracts.DEFAULTS/TECHNICAL_MAX`, backend `converse` | Request 256 KiB default, 512 KiB max; backend 544 KiB serialization guard | B engineering envelope, CLI `--request-bytes`; historical reason unknown | Retain; downstream journal/IPC must fit; diagnose independently of model |
| `ai.backend._cloud_request`, `cloud_worker` | Worker input 1 MiB, output 2 MiB; supervised timeout | A/B containment, not model context | Fail closed; no larger ceilings; retain |
| `contracts` output | 8192 default, 32768 configurable max tokens | B/D chosen output protection; `--output-tokens`, separate from actual model max | Incomplete output rejected; retain and disclose limitation |
| `contracts` deadlines, `Session.remaining` | Provider 180s default /600s max; tool None default /600s explicit max; active budget reserves 5s | B/C, `--provider-seconds`, `--tool-seconds` | Provider timeout pauses, no automatic retry; retain pending separate liveness design |
| `Session.__init__`, `ChatWorker` | Startup and read view <=60s, cancellation grace 5s; 64 MiB WAL growth guard | A/B pinned view and containment; not total investigation limit | Lost worker suspends; new view requires new session; retain |
| `supervision._exchange`, `runner.ForensicWorker` | 512 KiB framed IPC, operation IDs, .05s polling | A/B protocol framing | Invalid IDs/frames/EOF stop worker; retain |
| `worker.main`, artifact `limit_memory` | Child memory containment; results <= configured bytes+1024 | A/B; no arbitrary model code | Stop/contain; retain |
| `provider.validate/restore` | 128 native calls/response; 128 KiB text; 16 KiB args; 256 KiB continuation; 512 KiB response | B untrusted response allocation/closed structure, not cumulative quotas | Reject whole invalid envelope; no automatic repair; retain |
| `local.checked/local_schema` | Explicit loopback only, 4096..131072 configured tokens, temperature0..2; generation schema simplification only | A/B canonical argument validator remains authoritative | Reject incompatible config/arguments; retain |
| `local_context.ContextMeter` | 512 KiB HTTP; <=30s measurement; 131072 token array; exact per-session template/family parity; 32-token verified margin | A/B; local only; metadata can be untrustworthy | Pre-parity bytes+2048 reserve retained; defer bootstrap change pending independently validated rendering contract |
| `local.run_client` | Child input600 KiB; timeout<=600s; auxiliary<=30s; cleanup5s | A/B separate local client containment; server cleanup may be unknown | Retain; no server restart/config change |
| `Session.messages/local_messages` | Whole exchange retention; first block mandatory; context min(6000,request/5); cloud loses latest if oversized | D recoverable presentation, original journal retained | Add measured cloud planning and bounded whole-result replacement; never split native call/result pairing |
| `workspace.context/query` | Notes2, unresolved2, verified3, pending2; pages<=20 through contract /12k bytes default | D indexed projection not memory deletion | `memory` pagination remains; retain bounded state, preserve objective and preliminary reference |
| `preliminary.prepare` | Candidate pages3, chosen originals4, fields12, briefing<=16k and request/3 | D breadth/latency heuristic; no coverage certification | Preserve discovery algorithm; complete actions in journal; additional originals recoverable; defer selection retuning |
| `tools.page/preliminary_page` | <=10000 scalar positions; values1024 bytes marked truncated; result bound; original page<=40 fields | B/D bounded flattening, not completeness | Continuation and explicit field cap; preserve. Streaming arbitrary depth needs separate design |
| `contracts.FILTERS`, retrieval queries | Search20/page; original40/page; offset<=10000; basename10 and explicit EVTX <=24h window, cursor bounds | B/D bounded deterministic queries; scope A | Existing cursor/offset continuation, no lifetime page quota; >10000 generic offsets deferred pending keyset design |
| `tools.execute`, security/behavior services | Discovery pages<=10, candidate_limit<=1000, default previews5;12k result projection | B/D; coverage versus preview separate | Whole-population behavior analysis and coverage retained; no forensic rule/ranking changes |
| `assistant_search`, `assistant_intake` | Three originals/continuation; recommendations4; literals16; question8192 bytes | D presentation/input bound | Further pages supported; unsupported ambiguity clarified; retain |
| `assistant`, `workspace.assistant_summary` | Search history80/16KiB; summary80 fields/64KiB; eight notes/type | D automatic projections | Explicit next pages, complete journal retained; defer note pagination improvement |
| `Session.submit` failure guard | Three consecutive errors per submit; success resets | D cost-loop guard, not forensic boundary | Actionable errors, recoverable analyst pause; retain (no silent paid retry); document reset on new turn |
| `progress.Progress`, submit repetition | Exact exhausted search after delivered feedback, two additional request strikes; nonadvancing cursor2 | D proof of operational repetition, not reasoning-quality score | Recoverable pause; original reinspection permitted, analyst turn changes reconsideration; retain |
| `progress.completion` | One autonomous completion challenge per turn; narrow/inventory exempt | D avoids endless paid challenges | Inconclusive pause, no compulsory tool counts added; retain |
| `Session.checkpoint` | 600 active seconds default; configurable<=86400; check<=5s; default continues | B/D durable visibility, optional pause | No hidden elapsed investigation cap; retain |
| `Transcript`, `Session.admit` | Conversation256MiB/100000 events,600KiB/event; reserve2MiB/260 events; legacy4MiB/256 | A/B journal integrity and bounded storage | Notebook-capacity pause; retain ceilings; remove large up-front bounded-read allocation |
| `workspace.events`, `Workspace` | Streaming600KiB lines;64KiB manifest; SQLite .2s lock timeout; journal-before-projection | A/B private reconstructable memory | Failure stops, recoverable projection only; retain |
| `assistant_io.infer` | No-tool intent/interpretation messages, byte-only admission | D missing token check | Apply same independent cloud capacity measurement; preserve selection protection |
| `Session.close`, metrics exporter | COMPLETED means closed session, even after capacity pause | D misleading interpretation | Separate last execution/pause/assessment from lifecycle; historical unknowns retained |
| diagnostic scripts / provider compatibility | Synthetic explicit diagnostic time/output limits, not investigation allocations | B bounded diagnostic workload | Keep separate from live budgets; no hidden requests |

## Review boundaries

No financial hard limit exists; offline price estimates cannot enforce spend. No authority derives from operation count, hash-chain validity, AI notes, model confidence or successful session cleanup. Current APIs do not prove global forensic absence. Mandatory audit and read-view failures must remain fail-closed. The retired bounded Stage-A/S4 engine has separately versioned grants and ceilings; this release does not change those contracts.

## Supplied baseline and attribution

The investigator reports the 6.196 OpenAI `gpt-6.2-sol`/high/Responses/`store=false` Case 14 run, all six families, exploratory mode, inclusive `2026-09-30T05:00:00Z` to exclusive `2026-10-01T05:00:00Z`, existing defaults:

| Measurement | Supplied value |
|---|---:|
| Attempts / responses | 4 / 4 |
| Successful forensic operations / memory retrievals / failed operations | 31 / 2 / 0 |
| Searches / incomplete search pages / original inspections | 24 / 11 / 7 |
| Retrieved / disclosed records | 42 / 30 |
| Consolidations | 2 |
| Input / cached input / output / reported reasoning tokens | 58564 / 11052 / 1247 / 0 |
| Active / inference / worker / persistence seconds | 154.0176663 / 46.1873662 / 94.5654339 / 1.8116667 |
| Wall seconds / estimated reported cost | 322.1443225 / USD 0.1085992 |

The run paused at `CONTEXT_CAPACITY`, then `/exit` recorded session completion with confirmed cleanup. No final answer was produced. These are **user-supplied observations**, not an independently inspected transcript. The fifth request's bytes/content and the raw provider reasoning usage remain unknown. No provider context rejection was reported. Source proves the old units error and missing capability entry, not the exact size of the blocked request.

Historical native grammar, byte admission, lost preliminary briefing/context, generic feedback and shallow pagination illustrate application confounders. Prior genuine invalid model arguments/intent and unsupported reasoning also exist. This review does not retroactively certify attribution for every historical failure. Controlled comparisons must retain question, scope, mode, preliminary settings and budgets; changes in disclosed evidence/workload must be reported.

## Implemented corrections and explicit deferrals

1. `resources.model_capacity/capabilities`: exact documented model entry, dated provenance, input/output/context maxima separately. [Official GPT-6.2 Sol documentation](https://developers.openai.com/api/docs/models/gpt-6.2-sol), inspected December 3, 2026: 1,050,000 context, 922,000 input and 128,000 output tokens. No dependency upgrade, account request or model change. Other models use bundled metadata or explicit unknown fallback. No new investigator capacity override is introduced; unsafe capacity inflation is not a workaround.
2. `request_capacity/cloud_measure`: request bytes no longer derived from tokens. Existing 256 KiB default/512 KiB configurable ceiling and backend 544 KiB serialization guard stay unchanged. The default GPT-6.2 effective byte capacity therefore increases from 120832 to 262144 without increasing an engineering ceiling. Token checks independently reserve configured output and 2048 framing tokens.
3. Offline cached `o200k_base` tokenizer, only for the documented model: read existing cache, verify published dependency checksum, bounded asset size, never call its download loader. Approximate full restored-history JSON counts include tools, instructions, scope, workspace, tool results and opaque continuation, plus 20% uncertainty and framing. This is **not** a claimed exact GPT-6.2 tokenizer or Responses server count. Without assets, explicitly count UTF-8 bytes as conservative token fallback. No silent network requests. Unknown models retain conservative fallback. Successful usage comparisons are recorded without establishing universal parity.
4. `cloud_context.build`, `Session.messages`: measure before dispatch, retain whole native exchange blocks, omit older blocks, retain a complete preliminary briefing when spare space allows. If the latest exchange is too large, replace the largest whole original result payloads with bounded query/digest/EID recovery references. Small results stay exact; native assistant calls/opaque continuation remain untouched. No scalar is silently shortened. Original results and limitations remain in authoritative events and indexed actions. Recovery references explicitly say coverage/qualifications are omitted and are not inspected fields. If even this cannot fit, persist the precise reason and mandatory/latest component before pausing. This is reference recovery, **not** a semantic summary or guarantee that every relevant observation remains in context.
5. `workspace` itself is unchanged: exact original result hashes control field exposure; a reduced reference cannot match that hash or create field verification authority. IDs shown as references are counted as disclosed IDs, not verified fields. `verify_observation` still checks actual exposure plus worker original values. `tool_payloads` counts the representation actually sent. Rehydration creates fresh eligible disclosures.
6. `assistant_io.infer` now uses independent cloud token/byte admission as well. It does not rewrite the investigator's selected evidence or invoke autonomous recovery. Local admission is unchanged. Large mandatory human-led interpretation packets can still pause explicitly; a separate safe assistant page-composition design is deferred.
7. Cloud candidate/blocked diagnostics, estimate-versus-usage reconciliation and pause attribution are persisted without evidence values in ordinary status text. Full request history remains private. Diagnostics report SDK-restored serialization bytes; exact final Responses HTTP bytes are **unknown**, not falsely claimed measured. Existing backend transport validation still applies.
8. `transcript.load` uses <=64 KiB reads instead of requesting up to 256 MiB for a small file. Maximum sizes, event/hash/manifest/read-view validation and historical formats remain unchanged. The API still materializes the bounded complete event list; fully streaming legacy report/replay is deferred. `workspace.events` already streams.
9. Metrics separate last execution, pause/failure, last-turn answer/assessment, normal close, cleanup and unknown completion. A historical `paused` event followed by COMPLETED is incomplete. New CLI sessions record explicit `/exit` or `/cancel`; historical exit intent without that event remains unknown. Terminal usage now retains retrieved/disclosed counters. Original transcripts are never rewritten. “Answer returned” does not mean correct, complete or grounded forensic conclusion.

### Local, policy and pagination decisions

Local template probes validate message/tool representation but do not independently prove exact equivalence to generation framing before observed usage parity. Retain conservative bootstrap and per-family parity; reset on server/template mismatch. Changing this trust contract requires a dedicated validation experiment, not simply trusting `/props`. This may still reject a legitimate initial local request; diagnostics name that restriction.

Retain three consecutive recoverable tool errors per submit: exact feedback is supplied, successful operations reset the count, a fresh analyst turn resets the guard, and completed work survives. This is a cost-loop policy, not a security invariant. Retain the separate exhausted-search repetition guard after delivered feedback and the single exploratory completion challenge. Reinspection and changed investigator turns remain permitted. No automatic paid retries, repair calls or forced tool choreography added. Exposing more policy flags is deferred pending user experience review.

Generic offset10000/scalar10000 restrictions remain explicit bounded-query/flattening limitations. Existing search cursors and `memory` pages are recoverable, but arbitrary deep pagination requires stable keyset and scalar streaming changes. No lifetime page count is introduced. Three-record human continuation and preliminary four-original selection remain presentation choices; do not equate those with population coverage. Behavioral discovery rules, candidate ranking and all six families, the existing tool catalog and notebook operations remain unchanged.

## Reasoning usage diagnosis

Installed LiteLLM `responses/utils.py::ResponseAPILoggingUtils` translates `output_tokens_details.reasoning_tokens` into completion details; `conversational_ai.provider.generate` copies an integer without replacing missing values by zero. Mocked real Responses-to-completion round trips cover missing, explicit zero and positive12; each survives distinctly. The supplied historical zeros could be genuine provider-reported values or an upstream adapter default/omission in that run. Without its raw usage, exact attribution is unresolved; high effort alone proves no token expenditure. Metrics label **adapter-reported** zero/positive separately from missing; reasoning remains a subset of output and is never charged twice.

## Token-counting service decision

[OpenAI token-counting documentation](https://developers.openai.com/api/docs/guides/token-counting) describes a Responses input-count API. It would send evidence again, add latency and require explicit disclosure/accounting/error semantics. This release does not invoke it, assume it is free, or hide it inside admission. Offline approximation/fallback is chosen; provider rejection remains possible despite approximate admission. No inferred exact provider limit is fabricated.

## Validation and remaining limits

Focused validation: 199 existing regressions passed in 305.86 seconds; the final admission/baseline/argument-recovery run passed 24 tests in 14.42 seconds; after the explicit-exit telemetry refinement, 19 focused lifecycle/admission checks passed in 7.90 seconds. These sets overlap and are not added together. Offline diagnostic assertions and `git diff --check` passed; all three PowerShell blocks passed syntax parsing. No full-suite run. Tests use synthetic data and mock/scripted providers. No real case, evidence volume, original/copy transcript, provider inference, model configuration or GPU setting was accessed/changed. No full suite, commit or push. Passing mocks proves engineering behavior, not model reasoning quality.

Retained offline diagnostic: `scripts/diagnose_resource_fairness.py`. It asserts small/large admission, independent bytes, oversized exchange reduction, mandatory-envelope failure, consolidation, actual explicit-budget admission and incomplete-close reporting. Scripted failure/repetition/continuation and containment are exercised by the focused test commands in the acceptance block. It uses bounded synthetic allocations, not a memory-exhaustion test.

## Windows offline acceptance — one complete block

Run after manually committing/pushing development work. Uses the existing regular Python, test checkout and dependencies. No provider or case request is made. Results remain available even if a diagnostic/test returns nonzero; the archive is checked before the block reports status.

```powershell
$ErrorActionPreference = 'Stop'
Set-Location 'C:\tmp\locard'
git pull --ff-only
if ($LASTEXITCODE -ne 0) { throw 'Checkout update failed; resolve it before testing.' }
$versionText = python locard.py --version
if ($LASTEXITCODE -ne 0 -or ($versionText -join ' ') -notmatch '\b6\.197\b') { throw 'Expected Locard 6.197.' }
$versionText
$outputDir = Join-Path $env:TEMP ('locard-6197-offline-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $outputDir | Out-Null
$results = [System.Collections.Generic.List[object]]::new()
function Invoke-LocardCheck {
    param([string]$Name, [string[]]$StepArgs)
    $checkExit = 0
    try {
        & python @StepArgs 2>&1 | Tee-Object -FilePath (Join-Path $outputDir ($Name + '.txt'))
        $checkExit = $LASTEXITCODE
    } catch {
        $checkExit = 1
        ($_ | Out-String) | Add-Content -LiteralPath (Join-Path $outputDir ($Name + '.txt'))
    }
    $results.Add([pscustomobject]@{name=$Name; exitCode=$checkExit})
}
Get-Content docs\LOCARD_6_197_RESOURCE_MANAGEMENT_AND_MODEL_FAIRNESS.md | Tee-Object -FilePath (Join-Path $outputDir 'policy.txt')
Invoke-LocardCheck 'capacity' @('scripts\diagnose_resource_fairness.py','--capacity')
Invoke-LocardCheck 'offline-diagnostic' @('scripts\diagnose_resource_fairness.py')
Invoke-LocardCheck 'focused-regressions' @('-m','pytest','tests/test_resource_fairness.py','tests/test_openai_baseline.py','tests/test_conversational_ai.py','tests/test_conversation_resources.py','tests/test_local_context.py','tests/test_local_grammar.py','tests/test_investigative_progress.py','tests/test_preliminary_investigation.py','tests/test_assistant_mode.py','tests/test_assistant_intake.py','tests/test_assistant_continuity.py','tests/test_recorded_history.py','-q','--tb=short','-p','no:cacheprovider','--basetemp',(Join-Path $outputDir 'pytest-temp'))
$results | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $outputDir 'results.json') -Encoding utf8
$diffExit = 0
try {
    git diff --check 2>&1 | Set-Content -LiteralPath (Join-Path $outputDir 'diff-check.txt')
    $diffExit = $LASTEXITCODE
} catch {
    $diffExit = 1
    ($_ | Out-String) | Add-Content -LiteralPath (Join-Path $outputDir 'diff-check.txt')
}
git status --short | Set-Content -LiteralPath (Join-Path $outputDir 'git-status.txt')
git rev-parse HEAD | Set-Content -LiteralPath (Join-Path $outputDir 'head.txt')
$versionText | Set-Content -LiteralPath (Join-Path $outputDir 'version.txt')
$archive = $outputDir + '.zip'
# Logs only: don't archive potentially large pytest scratch databases.
Compress-Archive -LiteralPath @(Get-ChildItem -LiteralPath $outputDir -File | ForEach-Object FullName) -DestinationPath $archive
if (-not (Test-Path -LiteralPath $archive) -or (Get-Item -LiteralPath $archive).Length -eq 0) { throw 'Archive creation failed.' }
Write-Host ('Offline diagnostic archive: ' + $archive)
if (($results | Where-Object exitCode -ne 0) -or $diffExit -ne 0) { Write-Warning 'One or more checks failed. Review the retained archive before live acceptance.' }
else { Write-Host 'Offline checks passed. Live model quality remains untested.' }
```

## Separate live baseline (investigator only)

After offline acceptance, keep the existing environment key/provider/model and original question. Do not seed indicators or alter budgets. The source prompt must receive the **same actual source** from the prior run; no source ID is guessed here. Verify the authorization screen before consenting. These are corrected application defaults, not a model-only controlled comparison with 6.196.

```powershell
Set-Location 'C:\tmp\locard'
$env:LOCARD_OPENAI_REASONING_EFFORT = 'high'
$case = Join-Path $env:LOCALAPPDATA 'Locard\cases\14\case.db'
python locard.py --db $case investigation chat --mode exploratory --start '2026-09-30T05:00:00Z' --end '2026-10-01T05:00:00Z'
```

Existing provider must still be OpenAI / `gpt-6.2-sol`; cancel otherwise. This starts a fresh session and requires renewed approval. Keep preliminary configuration identical (the supplied baseline used defaults); no existing session is resumed. Type `/exit` only when ready to close, noting whether an answer, pause or failure preceded it.

## Provider-free live collection

Run only after the new live session closes. This copies the chosen transcript without changing original evidence or journal files. `metrics.json` includes capacity decisions, failure/pause attribution, usage states, estimate/report comparisons, timing, source/mode history references, disclosure counters, outcome and cleanup. `events.jsonl` preserves full original request/response/evidence history. No upload occurs. These files can contain sensitive evidence; inspect before sharing. The copied directory preserves the original session ID for subsequent integrity validation.

```powershell
Set-Location 'C:\tmp\locard'
$case = Join-Path $env:LOCALAPPDATA 'Locard\cases\14\case.db'
$root = "$case.conversations"
Get-ChildItem -LiteralPath $root -Directory | Sort-Object CreationTime -Descending | Select-Object -First 5 Name,CreationTime
$sessionId = Read-Host 'Exact NEW baseline session ID'
if ($sessionId -notmatch '^[0-9a-f]{32}$') { throw 'Invalid session ID.' }
$run = Join-Path $root $sessionId
$diagnostics = Join-Path $env:TEMP ('locard-6197-live-' + [Guid]::NewGuid().ToString('N'))
$copy = Join-Path $diagnostics $sessionId
New-Item -ItemType Directory -Path $copy -Force | Out-Null
python scripts\investigation_baseline_metrics.py $run --rates 2.00 0.10 10.00 | Set-Content -LiteralPath (Join-Path $diagnostics 'metrics.json') -Encoding utf8
if ($LASTEXITCODE -ne 0) { throw 'Original transcript validation failed; retained output is not a valid report.' }
Copy-Item -LiteralPath (Join-Path $run 'manifest.json'),(Join-Path $run 'events.jsonl') -Destination $copy
python scripts\investigation_baseline_metrics.py $copy --rates 2.00 0.10 10.00 | Set-Content -LiteralPath (Join-Path $diagnostics 'copied-metrics.json') -Encoding utf8
if ($LASTEXITCODE -ne 0) { throw 'Copied transcript validation failed.' }
$archive = $diagnostics + '.zip'
Compress-Archive -LiteralPath $diagnostics -DestinationPath $archive
if (-not (Test-Path -LiteralPath $archive) -or (Get-Item -LiteralPath $archive).Length -eq 0) { throw 'Archive creation failed.' }
Write-Host ('Private live baseline archive: ' + $archive)
```

Rates are the documented short-context Standard rates at review, not an invoice or financial guard. Cache-write fees, longer contexts, tiers and unknown failed attempts can change costs; supply applicable rates. Reasoning is already inside output. Preserve 6.196 artifacts separately. Historical telemetry without a last-turn event remains unknown; COMPLETE session status alone is never sufficient to certify investigative completion.
