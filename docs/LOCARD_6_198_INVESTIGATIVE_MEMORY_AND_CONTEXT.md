# Locard 6.198 — Effective investigative memory and context

Implementation review: 2026-12-06. Starting committed revision: `ce465c9`, application version 6.197 (the commit subject says 6.196). This document describes the uncommitted 6.198 working tree. `pyproject.toml` remains the version authority. No private case, historical transcript, live model, GPU or paid inference was accessed for this work.

## Baseline and diagnosis

The following is **user-supplied 6.197 telemetry**, not an independently inspected run. Case 14 used OpenAI `gpt-6.2-sol`, high reasoning, Responses with `store=false`, exploratory mode, all six artifact families, 2026-09-30 05:00Z inclusive to 2026-10-01 05:00Z exclusive. Request bytes were 262,144, output tokens 8,192, with no optional cumulative budgets.

| Measurement | Recorded baseline |
|---|---:|
| Active / wall seconds | 2,607.7836702 / 2,710.4612211 |
| Inference / worker / search / persistence seconds | 1,649.3750979 / 673.7903684 / 689.6275742 / 47.2006375 |
| Attempts / responses / uncertain attempts | 124 / 123 / 1 |
| Successful operations / forensic / failed / memory | 866 / 839 / 2 / 26 |
| Original inspections / searches / incomplete pages | 473 / 317 / 117 |
| Retrieved IDs / disclosed original records / fields | 149 / 134 / 3,777 |
| Consolidations / checkpoints / result reductions | 96 / 4 / 0 |
| Input / cached input / output / reasoning tokens | 6,019,384 / 449,448 / 56,941 / 2,254 |
| Estimated cost | $11.7542268; supplied estimate, not invoice |
| Serialized / repeated evidence / repeated memory bytes | 27,569,358 / 16,515,687 / 674,467 |
| Journal events / notes | 4,449 / 1 |
| Exact repeated arguments / nonproductive / feedback | 130 / 30 / 30 |
| Verifications / distinct / duplicate | 49 / 18 / 31 |

Repeated arguments: verification 31, security discovery 23, original inspection 22, search 20, behavioral discovery 15, overview 9, memory 9, timeline 1. All 123 responses requested tools; no final answer or useful final assessment was recorded. Analyst cancellation preceded exit, with cleanup confirmed. The one note at event 1903 preceded 75 later requests.

All 124 requests used the conservative byte fallback. Largest reported input was 65,595 tokens (~7.1% of the configured 922,000 input allowance); mean 48,938. Maximum request bytes were 261,305, median 243,157; untrimmed maximum 414,133. Retained history median was six blocks, maximum nine. No capacity pauses or result reductions occurred. Historical automatic projection exposed three verification references without actual values; pending searches were omitted 123 times, active/unresolved notes 75 times.

Source-confirmed limitations were in `workspace.py:Workspace.context/query` and `service.py:Session.messages`: tiny fixed category counts, a 6 KB category-drop rule, and verification rows carrying references rather than useful verified values. `cloud_context.py:build` could therefore preserve a technically valid request while losing useful earlier knowledge. The application byte envelope, not demonstrated provider exhaustion, constrained history. These observations do **not** prove that memory loss alone caused the model's repeated operations or lack of an answer.

## Changes and authority

`conversational_ai/investigative_state.py` supplies `investigative-state-v1`, a projection of the existing journal and workspace. Workspace schema version is **4**, separate from the forensic case schema. There is no case migration and no second evidence database.

| Projection | Meaning and persistence |
|---|---|
| `retained_values` | Deduplicated exact `(EID, pointer, value, timestamp meaning)`, original event, descriptor, disclosed flag and first independent verification event |
| `retained_origins` | Every contributing original-result event; no invented source |
| `retained_actions` | Effective arguments, operation/result identity, status, scoped coverage, pagination, limitations, reuse and recorded operational progress |
| `event_locations` | Indexed journal offsets for retrieving an exact retained result without loading the full journal |
| Existing notes and revisions | Hypotheses, alternatives, missing information, questions, analyst assertions and supersession remain separate and unverified |

Indexes cover observation identity/disclosure/verification, action query signature and event references. Foreign keys and the existing journal-first transaction boundary remain: append succeeds before projection, one idempotent SQLite transaction applies each event, chain/frontier advances atomically. Reconciliation validates the journal before applying missing events; a fresh projection can reconstruct historical journals. Old workspaces are not silently converted or trusted as resumed authorization. Existing private-directory, file-identity and companion-file checks remain. Workspace fingerprints change because the projection schema changes; evidence fingerprints do not.

Values are retained only from original scalar fields, never truncated/redacted previews. Disclosure still comes exclusively from the existing exact-result exposure ledger. A verified-value projection additionally requires a successful `verified_observation` matching an actually disclosed original. Duplicate verification events remain in the journal while the useful observation is deduplicated. Original/derived basis and timestamp meaning are retained; model prose never enters the verified table. Stored historical values do not establish causality, successful execution or a fresh inspection.

`Session.investigative_context` binds state to the authorization/read view and original objective/selected evidence. It streams indexed SQL results rather than loading the workspace into RAM. Relevance uses objective terms and selected EID, with deterministic rotating ties; it changes **memory presentation**, not evidence search or candidate ranking. Categories share capacity round-robin rather than imposing three-observation/two-note quotas. Complete items are omitted rather than silently shortening original values. Counts, omissions and recovery paths are explicit. At most 4,096 candidate rows are inspected per projection; database sorting can still cost work on large workspaces. No FTS dependency was added.

The latest complete exchange and required instructions/tool catalog are reserved before allocating historical memory, so a small fresh original page is not displaced by memory. Memory capacity is the minimum of 512 KiB, one third of request bytes and one third of documented/fallback input tokens expressed conservatively as bytes. Local capacity is additionally clamped to its configured context/output reservation. Final requests still pass the real cloud/local admission checks. Local consolidation can remove optional original/action projections before retaining verified values and active notes; an envelope that still cannot fit pauses explicitly. Large-context metadata does not override the independent application or journal ceilings.

The timestamp inventory preserves exact values and meanings. It intentionally does **not** assert a total ordering across hosts, timezone uncertainty or different timestamp semantics. No new chronology/correlation heuristic was introduced.

The human-led interpretation path (`assistant_io.infer`, except intent classification) also receives the bounded historical state. Existing selected evidence, aliases, interpretation-only behavior and scope routing remain intact.

## Exact operation reuse

`retained_result` considers the existing six search/overview operations only, matching exact effective arguments in the same authorization and pinned read view. It validates the indexed journal event hash and tool/arguments, then the service checks the worker's current read-view identity before returning the original result. Metadata explicitly states `fresh_search=false`, original operation/event, reason and original population identity. The full coverage and continuation data remain. Partial pages remain partial; failures are not reused. Different pages/arguments/views do not reuse.

`show_evidence` and `verify_observation` always execute afresh. There is no new prohibition on repeated inspection. No newly dispatched original values means no newly acquired verification authority. Reused exact values acquire disclosure only through the existing actual-request exposure mechanism. Human-directed operations retain their existing fresh execution path; reuse is in autonomous `Session.submit`.

The progress comparator excludes execution provenance from its stable result digest, so a cached empty result does not look like new evidence. Existing repetition/recovery thresholds are unchanged. Search reuse is counted separately from fresh forensic operations and exact repeat attempts. It consumes an authorized operation slot, but not a new forensic search. Canonical own-journal offsets are expected; inconsistent/noncanonical locator data fails closed rather than falling back to an unverified result.

## Larger cloud envelope, with measured transport proof

| Policy | 6.197 | 6.198 |
|---|---:|---:|
| OpenAI default application request bytes | 256 KiB | 1 MiB |
| Explicit maximum request bytes | 512 KiB | 2 MiB (OpenAI) |
| Local default / maximum | 256 / 512 KiB | unchanged |
| Cloud conversational transport guard | 544 KiB | 3 MiB |
| `provider_attempt` event, new `cloud-context-v2` profile | 600 KiB | 3 MiB |
| Other event / legacy event limit | 600 KiB | unchanged |
| Total conversation journal | 256 MiB | unchanged |
| Pre-request journal reserve, cloud / local | 2 / 2 MiB | 8 / 2 MiB |

The reserve covers a larger attempt plus bounded response/accounting and terminal publication. It makes journal exhaustion fail before dispatch; it is not an increased total journal allowance. Other structured cloud operations retain their 1 MiB worker-input limit. Output caps, optional cumulative budgets, worker containment, source/time scope, cancellation and local grammar are unchanged. No automatic retry or fallback was added.

Production changes cover `resources.cloud_measure`, `ModelBackend.converse/_cloud_request`, the one-shot cloud worker, and manifest-aware journal writer/readers. A real supervised child with socket access forbidden and HTTP mocked exercised the installed LiteLLM/OpenAI Responses conversion: **1,818,237 application bytes**, **1,819,297 restored representation bytes**, and **618,653 actual mocked HTTP bytes**, carrying all **300,000 Unicode characters**. It retained `store=false` and high reasoning. The resulting large event was journaled and reconstructed twice identically. Adapter-side token estimation in that test is stubbed; the admission measurement is the production conservative fallback, not a measured real-model token count. Larger transport is demonstrated, not inferred from a new CLI constant.

The default is four times the prior byte envelope; an explicit 2 MiB test envelope is eight times the old default. This does not promise using all 922,000 input tokens: escapes, tool schemas, tokenizer uncertainty and independent memory/security ceilings still matter. Input saturation is not a quality goal.

`scripts/setup_offline_tokenizer.py` reports actual cache availability by default. Only explicit `--install` downloads the public, size-bounded, SHA-256-pinned o200k tokenizer asset. No investigation silently downloads it. Missing assets retain the clearly reported byte fallback. Approximate tokenization includes uncertainty; it is not provider parity or a paid token-count request.

## Separately identified prompt change

One passage in `service.SYSTEM` now encourages exploring other activity when it materially resolves the question, returning a useful partial/inconclusive assessment with evidence gaps, and using retained state without claiming fresh work. Certainty and exhausting every lead are explicitly not prerequisites. This is guidance only: no forced answer, operation minimum, note quota or new repeat threshold. All forensic qualifications and authorization instructions remain. Therefore a future live comparison measures memory/envelope/reuse **and this small prompt change**, not just model substitution.

## Offline diagnostic and limitations

`scripts/analyze_investigation_continuity.py` validates a user-selected journal/manifest chain, streams events without opening the case or creating a workspace, and reports request sizes, actual reported token counts, finishes, exact repeat signatures, distinct/duplicate verifications and per-request state categories. Repeated verification is correlated with actual value presence, reference-only presence or unknown representation in preceding prepared messages. Default output excludes narrative, original values and raw query arguments. `--private-details` explicitly includes verified values. Prepared presence is not model attention or causal attribution; hash integrity is not semantic entailment. Missing historical telemetry remains unknown.

`scripts/diagnose_memory_continuity.py` creates only disposable synthetic evidence and retains a journal/reconstructions. It establishes three distinct verified values (plus one duplicate verification), two differently scoped negative searches, an explicit hypothesis and unresolved questions. It proves important values and unresolved state survive eight later note operations and 80 subsequent unrelated exchanges, duplicate verification remains auditable, a repeated empty search is reused, two replays match and original synthetic bytes remain unchanged. It uses the previous 256 KiB envelope to isolate memory improvements from the larger cloud default. Its provider responses are scripted; it cannot establish model reasoning quality. The last synthetic prepared/response pair is explicitly generated for continuity inspection, not an actual SDK call. The separate larger-request test exercises the actual SDK adapter with mock HTTP.

Focused results are recorded below after completion. No full suite, private historical diagnostic, external inference or paid request was run. Existing forensic tests retain their assertions; the workspace schema-version expectation changes from 3 to 4. The old continuity diagnostic now requires the previously lost value to remain present, and the tokenizer test supplies normal module identity for relative imports while keeping its network prohibition. Initial integration defects (reuse metadata affecting progress and memory crowding out smaller envelopes) were corrected and their regressions rerun. A loopback mock required execution outside the restricted sandbox; it then passed without a real local model.

Remaining limitations: no guarantee that a model will use memory or return a useful conclusion; broad metadata may still consume projection space; large original items can be omitted atomically; relevance is deterministic lexical selection, not semantic adjudication; no automatic notes or new relationship authority; whole-journal replay remains an explicit historical operation. Original-observation payload duplication is bounded/deduplicated by identity, but SQLite disk growth still depends on the number of unique original fields. Total journal and context limits remain technical safeguards. No conclusion is certified merely because the model says it finished.

## Copy/paste offline Windows acceptance

After the analyst commits/pushes the development change, run the following in the separate checkout. No paid investigation starts. Logs and synthetic artifacts survive failures. The archive contains diagnostics/test logs, not real case evidence or historical journals.

```powershell
$ErrorActionPreference = 'Stop'
Set-Location 'C:\tmp\locard'
git pull --ff-only
if ($LASTEXITCODE -ne 0) { throw 'Resolve checkout update before testing.' }
$versionText = python locard.py --version
if ($LASTEXITCODE -ne 0 -or ($versionText -join ' ') -notmatch '\b6\.198\b') { throw 'Expected Locard 6.198.' }
$out = Join-Path $env:TEMP ('locard-6198-offline-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $out | Out-Null
$versionText | Set-Content -LiteralPath (Join-Path $out 'version.txt') -Encoding utf8
$results = @()
function Run-OfflineCheck {
    param([string]$Name, [string[]]$Arguments)
    $log = Join-Path $out ($Name + '.txt')
    $code = 1
    try { & python @Arguments 2>&1 | Out-File -LiteralPath $log -Encoding utf8; $code = $LASTEXITCODE }
    catch { ($_ | Out-String) | Add-Content -LiteralPath $log }
    [pscustomobject]@{check=$Name; exitCode=$code}
}
$results += Run-OfflineCheck 'tokenizer-status' @('scripts\setup_offline_tokenizer.py')
$results += Run-OfflineCheck 'memory-continuity' @('scripts\diagnose_memory_continuity.py','--output-dir',(Join-Path $out 'synthetic-memory'))
$results += Run-OfflineCheck 'larger-request' @('-m','pytest','tests/test_effective_investigative_memory.py','-q','-s','--tb=short','-p','no:cacheprovider','--basetemp',(Join-Path $out 'larger-test-temp'))
$results += Run-OfflineCheck 'focused-regressions' @('-m','pytest','tests/test_investigative_memory.py','tests/test_resource_fairness.py','tests/test_conversation_resources.py','tests/test_investigative_progress.py','tests/test_openai_baseline.py','tests/test_local_context.py','tests/test_preliminary_investigation.py','tests/test_assistant_continuity.py','tests/test_conversational_ai.py','-q','--tb=short','-p','no:cacheprovider','--basetemp',(Join-Path $out 'regression-temp'))
$results | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $out 'results.json') -Encoding utf8
git diff --check 2>&1 | Out-File -LiteralPath (Join-Path $out 'diff-check.txt') -Encoding utf8
$diffCode = $LASTEXITCODE
git status --short | Set-Content -LiteralPath (Join-Path $out 'git-status.txt') -Encoding utf8
git rev-parse HEAD | Set-Content -LiteralPath (Join-Path $out 'head.txt') -Encoding utf8
if (Test-Path -LiteralPath (Join-Path $out 'synthetic-memory\diagnostic.json')) {
    Copy-Item -LiteralPath (Join-Path $out 'synthetic-memory\diagnostic.json') -Destination (Join-Path $out 'memory-result.json')
}
$archive = $out + '.zip'
Compress-Archive -LiteralPath @(Get-ChildItem -LiteralPath $out -File | ForEach-Object FullName) -DestinationPath $archive
if (-not (Test-Path -LiteralPath $archive) -or (Get-Item -LiteralPath $archive).Length -eq 0) { throw 'Archive creation failed; raw outputs remain in the output directory.' }
Write-Host ('Archive: ' + $archive)
Write-Host ('Retained synthetic artifacts: ' + $out)
if (($results | Where-Object exitCode -ne 0) -or $diffCode -ne 0) { Write-Warning 'Checks failed. Review retained output before live testing.' }
else { Write-Host 'Offline checks passed; live investigative quality is not yet established.' }
```

Optional, explicit **public asset download**, separate from investigation:

```powershell
python scripts\setup_offline_tokenizer.py --install
python scripts\setup_offline_tokenizer.py
```

Provider-free historical analysis, user-selected readable journal only:

```powershell
Set-Location 'C:\tmp\locard'
$journal = Read-Host 'Full path to the selected conversation transcript directory'
$report = Join-Path $env:TEMP ('locard-continuity-' + [Guid]::NewGuid().ToString('N') + '.json')
python scripts\analyze_investigation_continuity.py $journal | Set-Content -LiteralPath $report -Encoding utf8
if ($LASTEXITCODE -ne 0) { throw 'Transcript validation failed; do not rely on the output.' }
Write-Host $report
```

## Separate live acceptance: analyst only

Preserve the original question verbatim, same selected source(s), provider/model, high effort and exploratory mode. No known indicators should be added. The supplied request does not include the exact original question/source IDs, so none are fabricated here. Verify them against the previous authorization screen before approval. Retain the same tokenizer state for a controlled comparison, or explicitly record changing it.

```powershell
Set-Location 'C:\tmp\locard'
python locard.py --version
$env:LOCARD_OPENAI_REASONING_EFFORT = 'high'
$case = Join-Path $env:LOCALAPPDATA 'Locard\cases\14\case.db'
python locard.py --db $case investigation chat --mode exploratory --start '2026-09-30T05:00:00Z' --end '2026-10-01T05:00:00Z'
```

Cancel if the provider is not OpenAI `gpt-6.2-sol` or scope differs. A fresh authorization is required. New default request capacity is 1 MiB; use an explicit `--request-bytes 2097152` only as a separately recorded policy choice. Optional time/request/token budgets remain analyst-controlled. Preserve API keys in the existing environment; never paste them into logs.

After closing the chosen run, use the historical analyzer above and `python scripts\investigation_baseline_metrics.py $journal` to collect existing durations, request/search/inspection counts, incomplete searches, usage and outcomes. Supply applicable pricing explicitly with `--rates` if estimating expenditure. Record time to first relevant finding and useful assessment from the actual transcript/analyst evaluation, not invented telemetry. Compare verified-value retention, correlation quality, repeated original/negative operations, consolidation, reported tokens, expense and final answer usefulness. An answer alone does not demonstrate completeness. No automatic upload or copy of sensitive evidence is required.

## Focused validation ledger

| Run | Result | Interpretation |
|---|---|---|
| Conversational, assistant continuity, resources, progress and OpenAI baseline collection | 116 passed, one tokenizer test-harness failure; 373.26 s | Missing module identity in isolated `exec`, corrected without allowing downloads |
| Workspace, local context, preliminary briefing, assistant mode/intake and provider collection | 108 passed, three memory-pressure failures; 314.42 s | Two fresh-page displacement regressions fixed by reserving the latest exchange; one stale expectation required losing the verified value |
| New memory/large-worker tests, all three pressure cases, tokenizer isolation and cross-artifact scenario | **13 passed; 134.82 s** | All four failures above resolved; real child timeout/interruption and journal limits included |
| Earlier repetition/cross-artifact focused rerun | **13 passed; 45.09 s** | Reuse metadata does not reset progress |
| Local first-briefing loopback test | **1 passed; 15.55 s** | Outside sandbox, synthetic mock only |

New `tests/test_effective_investigative_memory.py` covers deduplicated values and omitted history, negative coverage/reuse binding, fresh verification, invalid read-view and locator rejection, unknown historical diagnostics, real large worker/adapter transport and replay, cancellation, timeout and profile-specific journal ceilings. Existing workspace tests cover journal-first rollback/reconciliation, revisions, filesystem redirection and read-only evidence; local tests cover template/tokenizer parity and tool sequencing; assistant continuity tests cover selected evidence and pagination; resource tests cover explicit budgets, disclosure reduction and no hidden tokenizer network. No security assertion was weakened.

The runtime `--version` command reported 6.198 and also emitted a sandbox audit-coverage warning. No audit setting was changed or bypassed. Resolve any equivalent warning in the real test checkout before authorizing a live investigation; this task does not establish that warning's cause outside the sandbox. Tokenizer status here is unavailable/fallback, with no download attempted. The four PowerShell blocks above passed PowerShell syntax parsing (commands were not executed against the test checkout).

Final continuity/assistant follow-up: **9 passed in 192.29 s**, with the expanded continuity scenario initially exceeding its deliberately tiny 48 KB projection (coverage omissions were reported rather than altered). That diagnostic now isolates memory at the **previous production 256 KiB** request envelope, still forcing history consolidation, and passes separately: **1 passed in 42.27 s**. Final state contains three exact verified values, 37 disclosed originals, ten active notes and nineteen completed-action summaries. The synthetic journal is 1,928,012 bytes and its reconstructable workspace 1,159,168 bytes; these are disk measurements, not process peak RAM. All new diagnostics preserve their data on failure.

This final adjustment is to the diagnostic fixture's explicit request allowance, not another production default increase. The independent 28/32/40 KB regression cases pass and demonstrate bounded operation under tighter capacity; no test requires that every item fit every arbitrarily small envelope. Omission accounting is mandatory.
