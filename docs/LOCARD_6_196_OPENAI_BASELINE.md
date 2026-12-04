# Locard 6.196 — OpenAI investigation baseline

Inspected December 3, 2026, starting from clean 6.195 commit `80f9107`. The supplied `C:\tmp\locardmemory\LOCARD_UNIFIED_HANDOVER.md` describes a dated 6.70 snapshot, including optional OpenAI through LiteLLM, environment credentials and explicit cloud disclosure. Current source takes precedence for commands and investigation behavior.

## Existing support and minimum changes

OpenAI conversational support already existed: `ModelBackend.converse` → supervised `_cloud_request` → `cloud_worker.generate` → `conversational_ai.provider.generate` → LiteLLM. Arbitrary configured model names and `OPENAI_API_KEY` were already supported. `Session` requires provider/model agreement and explicit approval before initializing its evidence read view or making model calls. Local support and worker containment remain unchanged.

Configuration alone was insufficient for the requested baseline. This release adds only:

- Process-local `LOCARD_OPENAI_REASONING_EFFORT` (`low`, `medium`, `high`, `xhigh`, `max`). Captured when the OpenAI backend is constructed and forwarded through existing supervised requests. Unset preserves the provider's effort default. Local backends ignore it.
- Explicit LiteLLM Responses bridging for configured reasoning or GPT-6.2 models. GPT-6.2 tool calls require Responses. The installed adapter needed an explicit allowance for the supported `tool_choice` parameter; strict handling (`drop_params=False`) and zero automatic retries remain intact.
- `store=false` on OpenAI conversation requests. Responses requests ask for encrypted reasoning continuation, using the existing bound opaque history contract. This disables optional response storage, **not** all provider retention or abuse-monitoring policies; it does not confer Zero Data Retention eligibility.
- Provider/model/effort/storage/transport metadata in retained responses, cached-input and reasoning-token counts when reported, and terminal wall/inference/worker/persistence durations. Existing aggregate budget accounting is unchanged; reasoning tokens are not added to output tokens twice.
- A provider-free, read-only metrics exporter using the existing transcript integrity validator.

Version is **6.196**, solely in `pyproject.toml`. No investigation prompt, retrieval algorithm, ranking, tool catalog, orchestration decision, authorization rule, evidence verification, memory selection, presentation or existing limit was changed. The additions to `Session` are telemetry only. No full suite, case access, live model inference, dependency installation, commit or push was performed.

## Model verification

Official OpenAI documentation inspected December 3, 2026 identifies **`gpt-6.2-sol`**, supports high reasoning and requires Responses for its tool calls:

- [Model catalog](https://developers.openai.com/api/docs/models)
- [GPT-6.2 Sol](https://developers.openai.com/api/docs/models/gpt-6.2-sol)
- [GPT-6.2 migration and parameter guidance](https://developers.openai.com/api/docs/guides/latest-model)

Public availability is confirmed from documentation. **Access for your API project has not been tested.** The optional model-retrieval check below verifies authenticated model-catalog access without sending case content or generating a paid answer. It does not guarantee generation permissions, available quota or successful investigation quality.

## Exact PowerShell configuration and launch

After committing/pushing and updating the test checkout, use its existing regular Python environment. Change only the checkout path if yours differs. Do not place the API key in a command literal, file, transcript, `setx`, or a Locard preference.

```powershell
Set-Location 'C:\tmp\locard'
$python = 'python' # Or the full path to your existing working Python executable.
& $python locard.py --version # Must report Locard 6.196.
if ($LASTEXITCODE -ne 0) { throw 'Version check failed.' }

$model = 'gpt-6.2-sol'
$env:LOCARD_OPENAI_REASONING_EFFORT = 'high'
if (-not $env:OPENAI_API_KEY) {
    $secureKey = Read-Host 'OpenAI API key (process environment only)' -AsSecureString
    $keyPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureKey)
    try { $env:OPENAI_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($keyPointer) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($keyPointer); $secureKey.Dispose() }
}

# Authenticated model availability check: no inference and no case information.
try {
    $modelInfo = Invoke-RestMethod -Method Get -Uri ('https://api.openai.com/v1/models/' + [Uri]::EscapeDataString($model)) -Headers @{ Authorization = 'Bearer ' + $env:OPENAI_API_KEY } -ErrorAction Stop
    if ($modelInfo.id -ne $model) { throw 'Unexpected model identifier.' }
    Write-Host ('Model catalog access confirmed: ' + $modelInfo.id)
} catch { throw 'Model availability check failed. Check the API key, project permissions and requested model. No investigation was started.' }

# Persists provider/model and disclosure acknowledgement, never the API key.
& $python locard.py ai provider openai --model $model --acknowledge-cloud
if ($LASTEXITCODE -ne 0) { throw 'Provider configuration failed.' }

$case = Join-Path $env:LOCALAPPDATA 'Locard\cases\14\case.db'
& $python locard.py --db $case evidence source list --ids
if ($LASTEXITCODE -ne 0) { throw 'Source listing failed.' }

# Fresh autonomous conversational investigation; no old grant/session is resumed.
& $python locard.py --db $case investigation chat --mode exploratory
```

At the prompts:

1. Enter the actual approved source ID from the listing. For multiple sources, put repeated `--source <actual-id>` options on the launch command instead.
2. Enter the **same inclusive start and exclusive end** used for the local baseline, with explicit UTC or offset. No dates or source IDs are guessed here.
3. Paste the same original investigation question. Do not improve the question, switch mode or add preliminary searches merely for this comparison.
4. Verify Case 14, source/window, provider **openai**, model **gpt-6.2-sol**, read-only access and disclosure description. Approve only if correct. `--acknowledge-cloud` does **not** replace this per-investigation approval.
5. Let the existing autonomous exploratory loop run. Keep the question and all resource flags identical to the comparison run; this command uses unchanged defaults (including 180 s per request and 8192 output tokens). High reasoning consumes some output allowance and may produce a truncation/timeout failure; record that result rather than silently increasing limits.
6. `/status` shows existing usage. Use `/exit` after the response to close the notebook and record terminal metrics. Ctrl+C retains existing cancellation/containment behavior and attempts finalization. If terminated forcibly, missing terminal metrics remain unknown.

For a baseline of the **human-led** local assistant instead of the autonomous investigator, change only `--mode exploratory` to `--mode assistant` and keep the same question sequence. Do not compare different modes as if model choice were the only difference.

This creates a new session under `case.db.conversations/<session_id>/`; it does not resume a previous session or reuse its authorization. No local server must be stopped, restarted or reconfigured. Provider selection leaves existing local executable/GGUF configuration intact. To return to local configuration later: `python locard.py ai provider local`; external local conversation still uses its existing explicit endpoint flags.

## Transcript and metrics

After exiting normally, identify the new directory by its creation time and verify the manifest's model/session. If several sessions exist, select the intended one explicitly; “latest” alone is not proof of identity.

```powershell
$root = "$case.conversations"
Get-ChildItem -LiteralPath $root -Directory | Sort-Object CreationTime -Descending | Select-Object -First 5 Name,CreationTime
$sessionId = Read-Host 'Exact new session directory name'
if ($sessionId -notmatch '^[0-9a-f]{32}$') { throw 'Invalid session directory name.' }
$run = Join-Path $root $sessionId
Get-Content -LiteralPath (Join-Path $run 'manifest.json') -Raw

# Read-only export; output goes to a separate diagnostic folder, not case evidence.
$out = Join-Path $env:TEMP ('locard-openai-baseline-' + $sessionId)
New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
& $python scripts\investigation_baseline_metrics.py $run --rates 2.00 0.10 10.00 | Set-Content -LiteralPath (Join-Path $out 'metrics.json') -Encoding utf8
if ($LASTEXITCODE -ne 0) { throw 'Transcript validation/export failed. Do not rely on incomplete metrics.' }
Copy-Item -LiteralPath (Join-Path $run 'manifest.json'),(Join-Path $run 'events.jsonl') -Destination $out
Write-Host ('Sensitive baseline artifacts: ' + $out)

# Optional after all testing; removes credentials only from this PowerShell process.
Remove-Item Env:OPENAI_API_KEY -ErrorAction SilentlyContinue
Remove-Item Env:LOCARD_OPENAI_REASONING_EFFORT -ErrorAction SilentlyContinue
```

The exporter verifies the complete manifest/hash chain before returning a report; it performs no provider requests, evidence queries, workspace writes or original-value revalidation. Transcript integrity is not proof of forensic entailment. Copied transcripts/metrics can contain sensitive forensic text and must be protected accordingly. Existing `workspace.db` remains the reconstructable investigation memory; the journal is authoritative.

| Requested measurement | Source / limitation |
|---|---|
| Model and effort | Authorization, provider configuration and per-response settings; requested settings are not provider-internal attestation |
| Total duration | Terminal monotonic wall time from approval through cleanup; includes investigator idle time. Existing active time is separate |
| AI duration | Existing accumulated provider timing, including transport/validation rather than pure GPU generation |
| Evidence search duration | Recorded search-result/failure durations; missing timing count exposed |
| Model requests | Provider attempts and acknowledged responses separately; uncertain outcomes not assumed free |
| Input, cached input, output, reasoning | Provider-reported usage; missing counts remain visible, not guessed zero. Reasoning is included within output |
| API cost | Offline estimate from supplied prices for reported tokens; no financial enforcement or billing attestation |
| Searches/failures/incomplete | Search attempt/failure events and page coverage; an incomplete page is not necessarily a permanently incomplete investigation |
| Original inspection | `show_evidence` and `preliminary_original` attempts, not an assertion that every attempt succeeded |
| Conclusions | Existing completion assessments plus last stop-response text, explicitly unverified; full responses remain in journal |
| Cleanup | Existing terminal worker/read-view confirmation; absent terminal state remains unknown |

Pricing at inspection: GPT-6.2 Sol Standard short-context input $2/MTok, cached input $0.10/MTok, output $10/MTok ([official pricing/model page](https://developers.openai.com/api/docs/models/gpt-6.2-sol)). The estimate excludes cache-write surcharges, unreported attempts and other charges; long-context/tier rates differ. It is **not an invoice**. Supply current applicable rates to `--rates`; no prices are embedded in production behavior. If usage is missing or inconsistent, the estimate is null. Reasoning tokens are never billed a second time in the calculation.

## Validation and boundaries

Focused validation: `tests/test_openai_baseline.py`, `tests/test_conversational_provider.py`, `tests/test_conversational_ai.py` and `tests/test_local_grammar.py`: 74 passed and two loopback-dependent local-provider tests failed in the sandbox (72.41 seconds). Both failed tests passed with loopback access (2 passed in 2.68 seconds). Thus all 76 selected tests passed across those runs; this was not a full-suite run. The two documented PowerShell blocks passed syntax parsing, and `git diff --check` passed.

The installed LiteLLM HTTP serialization test uses a mocked HTTP transport, blocks networking, and stubs only optional local token-estimation encoding so no tokenizer assets are downloaded. It checks the real `/v1/responses` body, high effort, disabled storage, encrypted continuation and native function-call round-trip. Other tests cover configuration propagation, credential redaction, usage extraction, costs and existing authorization/error/cancellation/local contracts.

Public model documentation is verified, but this task has not verified the user's project access, performed an actual OpenAI investigation, assessed forensic answer quality, changed historical transcripts, or repaired unrelated audit/storage warnings. Do not bypass a mandatory audit failure if encountered. The handover's older commands and snapshots are not used as current execution instructions.
