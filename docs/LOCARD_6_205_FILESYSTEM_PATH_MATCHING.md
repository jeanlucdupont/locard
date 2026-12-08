# Locard 6.205 — Filesystem Path Matching and Qualified Candidate Retrieval

## Baseline and diagnosis

2026-12-08. Started from clean committed 6.204 (`a7c0896`). Version authority `pyproject.toml` is now 6.205. No private case, mounted evidence, live model, provider configuration or resource setting was accessed or changed.

The source-confirmed gap is in `conversational_ai/assistant_files.execute`: 6.204 used one full-path query and had no qualified alternative after an empty completed result. The underlying strict query is behaving according to its contract in the synthetic reproduction. The precise source-volume metadata in the reported private case was **not inspected**, so this correction does not assert which private metadata value caused that run's mismatch.

### Existing path contract

- `artifacts/paths.normalize_path` performs comparison-only normalization (case, separators and recognized device prefixes); it never probes the analyst filesystem. It preserves path distinctions and marks short names, traversal and other unresolved forms rather than inventing their expansion.
- `retrieval/evidence.EvidenceQueries.search` uses indexed normalized object candidates, then applies the original context predicate. A drive-qualified input can match a volume-relative object only when source-context `volume_root` concatenation satisfies the requested path. Missing/conflicting or different drive metadata cannot certify that equivalence.
- `artifacts/mft` reconstructs volume-relative paths, stores path status in `mft_names`, and registers path objects. Multiple names/paths belong to the same evidence ID. A short-name spelling is not automatically expanded into a long-name spelling.
- `database/artifacts` maintains `evidence_objects` path/basename indexes; the existing basename discovery remains the candidate retrieval service.
- Guided setup asks for **Original volume root** (`interactive/setup.py`, source metadata). The mounted acquisition drive is not evidence of the original logical drive. Source assertions are metadata, not independent volume verification.

No global `path`, `process`, basename, source eligibility or normalization predicate changed.

## Bounded retrieval and qualification

Only an already approved, path-based MFT objective receives the following deterministic alternatives:

| Stage | Admission and behavior |
|---|---|
| Normalized path | Existing query and original investigator path; existing mappings remain enforced. |
| Volume-relative correspondence | Only after zero candidates and a completed, non-failed/non-incomplete previous search. For a normalized drive-qualified path, query its volume-relative hierarchy using the existing `path` service. This is a **qualified alternative**, not proof that the requested logical drive is the acquired volume. |
| Basename candidates | Only if the previous stage likewise completed empty. Use the existing indexed `object_basename` service. Preserve all returned candidates and assess their intact original paths. |

At most this fixed sequence is used; there is no new model loop, unrestricted search, quota, enlarged context or timeout. Existing admission checks and approved sources/time/families govern every call. A rejected, failed, incomplete or unperformed search does not silently trigger a broader substitute. Results retain all stage coverage/diagnostics and the original acquisition plan.

`exact-only`, `exact path only` and `only exact` wording prevents alternative retrieval. For example:

`Show exact-only filesystem metadata for "C:\Training\example.ps1"`

Use quoted paths when adding trailing wording or when a path contains spaces. Exact-only output remains the ordinary exact-query result; alternative records are not silently inserted.

## Candidate correspondence and chronology

`assistant_files.assess_paths` uses intact bounded original fields, not AI prose, host filesystem state or invented path mappings. Assessments are separate from original evidence pages and retain EID, requested path, original field pointers/values, source IDs, available original volume metadata, reconstruction statuses, retrieval method and truncation/redaction flags.

Categories distinguish normalized path correspondence, matching hierarchy with unverified volume, matching hierarchy with different/unverified drive, different directory hierarchy, and partial/unresolved paths. Unknown source metadata stays unknown. These are correspondence descriptions, not unique identity claims. A DOS alias remains unresolved unless another original path independently supplies the hierarchy. Multiple paths remain one EID; multiple records remain separate candidates for analyst review.

`assistant_search.continuation` reapplies correspondence labels to subsequent candidate pages; it preserves existing seen-ID accounting and cursors. New searches clear old correspondence context. No artifact-family quotas or count scans were introduced.

A historical file question keeps its earlier original security observation separate. On the initial result page, suitable path candidates receive SI/FN creation comparisons through the existing `assistant_collaboration.elapsed` service. Different-directory or unresolved-path candidates are not automatically linked for this calculation. Every comparison remains qualified by the candidate relationship; it establishes neither unchanged contents, unique file identity, execution nor causation. Later pages retain original timestamps and correspondence for explicit further inspection; automatic historical arithmetic currently applies to the initial acquisition answer.

A small related correction in `Tools` match-hint construction prepends a stored volume root only when the query is absolute. A relative query must compare its relative original directly. This corrects selection of displayed original match fields, not query eligibility or forensic authority. The bounded MFT page also selects the original `/context/volume_root` field when present, within the existing field limit; the normal view labels it as source metadata, not independently verified volume identity.

## Synthetic verification

The retained `scripts/diagnose_question_acquisition.py` still runs its original 6.203 scenario and deliberate invalid EVTX basename rejection. Its new independent fixture adds:

- A drive-qualified script reference in an original security event.
- Volume-relative long and DOS paths on one MFT record.
- Same-basename records in different directories.
- A second authorized source with a different original drive and the same relative hierarchy.
- Unknown mapping on the first source, distinct SI/FN creation clocks, and unchanged source bytes after investigation.

It exercises ordinary assistant discovery/selection, then `When was the script created?` without repeating the name. It requires both plausible source records to remain distinct, strict exact-only emptiness, qualified relative retrieval, eight unique basename candidates across continuation, no automatic comparison for different directories, zero inference, deterministic replay, cleanup and unchanged evidence hash. The qualified initial comparisons retain 24-second SI and 19-second FN differences in this synthetic fixture.

Focused tests also cover exact versus relative paths, different drive letters, short aliases, truncated paths, and rejected exact searches that must not fall back. Existing assertions concerning source/time authorization, original provenance, cancellation, cleanup, disclosure, replay and exploratory behavior remain unchanged.

## Results

| Check | Recorded result |
|---|---|
| Focused acquisition tests during development | 17 passed in 33.97 s after fixing synthetic setup/quoting and an edit encoding issue. No canonical assertions were removed. |
| Requested 209-test collection plus two new cases | **211 passed in 440.90 s (7 min 20 s)**, no warnings reported. |
| Final volume-metadata / original-field / acquisition subset | **38 passed in 97.65 s**. This rerun covers the final presentation/field-selection adjustment made while the larger collection was running. |
| Additional partial-reconstruction and exact-only wording assertions | **1 passed in 1.53 s** (included in an existing test; overlapping count). |
| Final standalone question-acquisition diagnostic | Exit 0; **8 original + 10 new invariants passed**. Original scenario retains 17 turns, 58 successful operations, two cache reuses and exactly one deliberate `TOOL_REJECTED`; the added independent path scenario makes zero model requests. |
| Source version / diff / acceptance block | **6.205**; `git diff --check` passed; one complete PowerShell block parses without errors. The block was not executed against the separate acceptance checkout. |

These are overlapping focused runs, not a full-repository suite or a performance benchmark. Local ignored outputs: `.local6205-acceptance.log`, `.local6205-final-path.log`, `.local6205-diagnostic-final.log`, and `.local6205-diagnostic-final/report.json`. No live provider, private-case access, commit or push occurred.

Changed files: `conversational_ai/assistant_files.py` (fixed-stage alternatives and correspondence), `assistant_search.py` (continuation qualifications), `assistant_presentation.py` (requested path and candidate labels), `tools.py` (relative match hints and bounded original volume field), `scripts/diagnose_question_acquisition.py`, `tests/test_question_acquisition.py`, `pyproject.toml`, `.gitignore`, and this document. All application paths above are under `forensic_assistant/`.


## Remaining limitations

- No private-case diagnosis or live quality validation was performed. Unknown/conflicting source-volume attribution is not repaired or inferred.
- No general DOS-name expansion, environment-variable expansion, device-to-drive mapping or suffix equivalence is added. UNC/device or ambiguous path forms retain the existing contract; no drive-relative stage is invented for them.
- Assessment sees only bounded original fields. Missing/truncated paths and absent reconstruction metadata limit correspondence; ordinary original pagination remains available. Exhausted pages do not prove historical absence outside recorded coverage.
- Only path-based MFT objectives get fallback. Existing browser, Registry, EVTX, Prefetch and Defender search semantics remain unchanged.
- Multiple candidates are not silently reduced to a unique file. A matching hierarchy alone cannot establish contents, causal origin or successful execution.

## Offline Windows acceptance

After your manual commit/push, run this block in the clean `C:\tmp\locard` checkout using its existing regular Python environment and dependencies. It preserves failed logs and verifies every archived top-level report's size and SHA-256. It runs the same acceptance collection (including the added cases) and expanded synthetic diagnostic; no private evidence or live providers are used. Full scratch journals remain outside the ZIP in the printed output directory.

```powershell
Set-Location 'C:\tmp\locard'
$out = Join-Path $env:TEMP ('locard-6205-' + [Guid]::NewGuid().ToString('N'))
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
    if ($version.exitCode -ne 0 -or (Get-Content (Join-Path $out 'version.txt') -Raw) -notmatch '\b6\.205\b') { throw 'Expected source version 6.205.' }
    $results += Run-Check 'focused-tests' 'python' @('-m','pytest','tests/test_question_acquisition.py','tests/test_conversational_continuity.py','tests/test_investigative_routing_retrieval.py','tests/test_collaborative_investigation.py','tests/test_assistant_mode.py','tests/test_assistant_intake.py','tests/test_assistant_continuity.py','tests/test_preliminary_investigation.py','tests/test_conversational_ai.py','tests/test_conversational_provider.py','tests/test_local_context.py','tests/test_local_parity_bootstrap.py','-q','--tb=short','-p','no:cacheprovider','--basetemp',(Join-Path $out 'test-temp'))
    $results += Run-Check 'synthetic-collaboration' 'python' @('scripts\diagnose_question_acquisition.py','--output',(Join-Path $out 'synthetic'))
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

For later analyst-only live acceptance, use the existing approved assistant workflow and select the relevant original file-bearing observation. Ask when the referenced file was created, then compare an explicitly exact-only full-path request with a normal filesystem path request. Review source IDs, original paths, volume qualifications, distinct SI/FN meanings and continuation before accepting any candidate. This document does not authorize or initiate a live provider request.
