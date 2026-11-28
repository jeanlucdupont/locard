"""Retained human-led synthetic scenario, invoked by diagnose_local_provider."""
import hashlib,json,sys,time
from pathlib import Path


def run(directory,client,timeout=180,output_tokens=2048,request_budget=12,live_progress=False):
    from scripts.diagnose_investigative_memory import synthetic_case
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.assistant import Assistant,render
    from forensic_assistant.conversational_ai.workspace import reconstruct,events
    from forensic_assistant.conversational_ai.progress_display import ProgressDisplay
    root=Path(directory);path,sid,before=synthetic_case(root)
    scope=authorize(path,[sid],'2020-01-01T00:00:00Z','2020-01-02T00:00:00Z',FAMILIES,'local',client.model_name,
        {'requests':request_budget,'provider_seconds':timeout,'output_tokens':output_tokens},local=client.conversation_binding())
    (root/'manual-scope.json').write_text(json.dumps(dict(case=str(path),source=sid,start=scope['start'],end=scope['end']),indent=2),encoding='utf-8')
    display=ProgressDisplay(sys.stderr,log_path=root/'progress.txt') if live_progress else None
    s=None;answers=[];failure=None;started=time.monotonic()
    try:
        s=Session(scope,client,lambda _:True,emit=display);a=Assistant(s)
        def ask(question,kind=None):
            selection=a.context()['suggestions'].index(kind)+1 if kind else None
            requests=s.used['requests'];answer=a.ask(question,selection=selection)
            answers.append(dict(question=question,selection=selection,answer=answer,requests=s.used['requests']-requests))
            return answer
        first=ask('We suspect reviewer.exe activity during the approved synthetic window. What retained evidence matches?')
        if not first['observations']:raise ValueError('Initial corroboration did not return observations')
        ask('When was the recorded activity?','process_timing')
        ask('What command line was recorded?','command_line')
        # The human scenario explicitly chooses one observed candidate, not the model.
        eid=first['observations'][0]['evidence_id']
        ask('What does the recorded command for evidence '+eid+' appear intended to do? Do not assume effects occurred.')
        ask('Show original evidence','inspect_original')
        ask('Summarize our findings','summary')
        negative=ask('Now corroborate the separate process absent-fixture-6193.exe within the same approved window.')
    except Exception as exc:failure=dict(category=type(exc).__name__,reason=getattr(exc,'category',str(exc)))
    finally:
        try:
            if s:s.close('DIAGNOSTIC_STOPPED' if failure else 'ANALYST_EXIT')
        finally:
            if display:display.close()
    (root/'conversation.json').write_text(json.dumps(answers,indent=2),encoding='utf-8')
    (root/'conversation.txt').write_text('\n\n'.join('Investigator > '+r['question']+'\n'+render(r['answer']) for r in answers),encoding='utf-8')
    if s is None:return dict(error='startup_failed',failure=failure)
    one=reconstruct(s.journal.path,root/'reconstructed-one');two=reconstruct(s.journal.path,root/'reconstructed-two')
    interpretation=next((r for r in answers if r['answer'].get('interpretation')),None)
    checks=dict(case_unchanged=hashlib.sha256(path.read_bytes()).hexdigest()==before,worker_closed=s.worker.process.poll() is not None,
        reconstruction_equal=one==two,complete_conversation=len(answers)==7,
        initial_service=bool(answers and answers[0]['answer']['service']=='corroborate_incident'),
        corroborated=bool(answers and answers[0]['answer']['observations']),
        substantive_command=any(f['field']=='/command_line' for r in answers for p in r['answer']['observations'] for f in p.get('fields',[])),
        deterministic_no_inference=all(r['requests']==0 for r in answers if r['selection'] is not None),
        interpretation_received=bool(interpretation),negative_corroboration=bool(answers and answers[-1]['answer']['status']=='matching_evidence_not_found'))
    requests=[e for e in events(s.journal.path) if e['kind'] in ('provider_attempt','provider_response','assistant_turn_timing','assistant_service_timing','assistant_provider_timing')]
    checks['interpretation_originals']=any(e['kind']=='provider_attempt' and e['data'].get('phase')=='interpretation' and 'reviewer.exe document' in json.dumps(e['data']['messages']) for e in requests)
    (root/'requests-and-timings.json').write_text(json.dumps(requests,indent=2),encoding='utf-8')
    return dict(mode='assistant',outcome='COMPLETED' if not failure else 'DIAGNOSTIC_STOPPED',failure=failure,checks=checks,
        journal=str(s.journal.path),manual_scope=str(root/'manual-scope.json'),usage=s.used,elapsed_seconds=time.monotonic()-started,
        quality_assessment=dict(intent_recognition='Review retained intent and actual investigator question',deterministic_answers='Inspect original values and timestamp meanings',interpretation='Human assessment required; structural acceptance is not semantic correctness'),
        limitation='Infrastructure checks do not prove natural-language recognition or interpretation quality. Review retained model responses and original fields. Generation throughput is not inferred.')
