"""Retained classification-only diagnostic using production routing; synthetic scope only."""
import hashlib,json,time,sys
from copy import deepcopy
from pathlib import Path

CASES=[
 ('We suspect reviewer.exe activity. What retained evidence matches?','corroborate_incident','new'),
 ('Search for the process reviewer.exe.','corroborate_incident','new'),
 ('Search for the process different.exe.','corroborate_incident','selected'),
 ('When did this happen?','process_timing','selected'),
 ('When was this process created?','process_timing','selected'),
 ('What command line was recorded?','command_line','selected'),
 ('What arguments were supplied?','command_line','selected'),
 ('What launched it?','parent_process','selected'),
 ('What started this process?','parent_process','selected'),
 ('What was its parent?','parent_process','selected'),
 ('What happened beforehand?','activity_before','selected'),
 ('What happened afterward?','activity_after','selected'),
 ('What does this command appear intended to do?','interpret_evidence','selected'),
 ('Did this process connect to the Internet?','unsupported_network','selected'),
 ('Did it create any files?','unsupported_files','selected'),
 ('Is there evidence of persistence?','unsupported_persistence','selected'),
 ('Show me more matching records.','matching_records','selected'),
 ('Show me all matching executions.','matching_records','selected'),
 ('What should I investigate next?','recommendations','selected'),
 ('What happened beforehand?','clarification','unselected'),
 ('Investigate a.exe and b.exe.','clarification','selected'),
 ('Search starting at 2030-01-01T00:00:00Z.','clarification','selected'),
]

def evaluate(session,context,question,expected):
    from forensic_assistant.conversational_ai.assistant_routing import classify,compatible
    from forensic_assistant.conversational_ai.assistant_intake import IntakeError,extract
    from forensic_assistant.ai.provider_diagnostics import ProviderFailure
    start=time.monotonic();session.started=start;before=dict(session.used);result=None;error=None;proposed=None
    try:
        proposed,origin=classify(session,question,context,force_model=True)
        # Preserve the raw valid intent even if service admission refuses it.
        compatible(question,proposed,context,origin)
        kind=proposed['intent']
        if kind==expected:result='correct_unsupported' if kind.startswith('unsupported') else 'appropriate_clarification' if kind=='clarification' else 'correct_intent'
        else:result='incorrect_intent'
    except IntakeError as exc:
        error=exc.category
        if exc.category=='unrelated_search_proposal':result='incorrect_intent'
        elif exc.category in ('invalid_candidate_reference','invalid_evidence_reference'):result='incorrect_or_missing_reference'
        elif exc.category in ('ambiguous_candidate','authorization_limitation','missing_information') and expected=='clarification':result='appropriate_clarification'
        else:result='invalid_output'
    except ProviderFailure as exc:result='provider_failure';error=exc.category
    except Exception as exc:result='provider_failure';error=type(exc).__name__
    value=dict(question=question,context=context,candidates=extract(question),expected=[expected],validated_intent=proposed,
        classification=result,error=error,seconds=time.monotonic()-start,
        usage={k:session.used[k]-before[k] for k in ('requests','input_tokens','output_tokens','tokens','operations')})
    session.event('assistant_intent_diagnostic',value)
    session.charge()
    return value

def run(directory,client,timeout=180,output_tokens=2048,request_budget=32,live_progress=False):
    from scripts.diagnose_investigative_memory import synthetic_case
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.assistant import Assistant
    from forensic_assistant.conversational_ai.workspace import events,reconstruct
    from forensic_assistant.conversational_ai.progress_display import ProgressDisplay
    root=Path(directory);path,sid,before=synthetic_case(root)
    scope=authorize(path,[sid],'2020-01-01T00:00:00Z','2020-01-02T00:00:00Z',FAMILIES,'local',client.model_name,
        {'requests':request_budget,'provider_seconds':timeout,'output_tokens':output_tokens},local=client.conversation_binding())
    results=[]
    display=ProgressDisplay(sys.stderr,log_path=root/'progress.txt') if live_progress else None
    s=None
    try:
        s=Session(scope,client,lambda _:True,emit=display)
        a=Assistant(s);first=a.ask('Search for the process reviewer.exe.')
        a.ask('Select synthetic control',reference=first['display_refs'][first['observations'][1]['evidence_id']])
        baseline=a.context()
        for question,expected,state in CASES:
            context=deepcopy(baseline)
            if state=='new':context.update(search_id=None,selected=None,explicit_selected=None,candidate_context=[],entities=[],evidence_ids=[])
            if state=='unselected':context.update(selected=None,explicit_selected=None)
            results.append(evaluate(s,context,question,expected))
    finally:
        try:
            if s:s.close('DIAGNOSTIC_COMPLETED')
        finally:
            if display:display.close()
    (root/'intent-results.json').write_text(json.dumps(results,indent=2),encoding='utf-8')
    (root/'intent-requests.json').write_text(json.dumps([e for e in events(s.journal.path) if e['kind'] in ('provider_attempt','provider_response','assistant_routing_context','assistant_proposed_intent','assistant_intent_diagnostic')],indent=2),encoding='utf-8')
    return dict(mode='intent_recognition',outcome='COMPLETED',results=results,checks=dict(
        semantic_routing=all(r['classification'] in ('correct_intent','correct_unsupported','appropriate_clarification') for r in results),
        classification_only=all(r['usage']['operations']==0 for r in results),
        case_unchanged=hashlib.sha256(path.read_bytes()).hexdigest()==before,worker_closed=s.worker.process.poll() is not None,
        reconstruction_equal=reconstruct(s.journal.path,root/'reconstructed-one')==reconstruct(s.journal.path,root/'reconstructed-two')),
        limitation='One deterministic synthetic baseline search establishes genuine aliases before classification tests. No forensic services execute for classified questions. Finite expectations do not certify arbitrary future questions.')
