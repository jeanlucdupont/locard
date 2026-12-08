"""Human-led application acceptance on synthetic evidence; no real provider."""
import hashlib,json
import pytest
from test_investigative_progress import session_for
from test_conversational_ai import reply
from forensic_assistant.conversational_ai.assistant import Assistant,validate_intent,render
from forensic_assistant.conversational_ai.service import Paused
from forensic_assistant.conversational_ai.workspace import events,reconstruct


def intent(kind='corroborate_incident',value=None,eid=None,**kw):
    return dict(contract='assistant-intent-v1',intent=kind,entities=[] if value is None else [dict(artifact='evtx',type='process',value=value,provenance='analyst text')],evidence_id=eid,time_reference='current_authorized_window',clarification='',**kw)


def initial(a):return a.ask('Suspected reviewer.exe activity',structured=intent(value='reviewer.exe'))


def test_human_multi_turn_and_reconstruction(tmp_path):
    seen=[]
    def interpret(messages):
        seen.append(messages)
        assert 'reviewer.exe document' in json.dumps(messages)
        assert not any(m['role']=='tool' for m in messages)
        return reply('The recorded command references a document; intended effects are not proven.')
    s,path,before=session_for(tmp_path,[reply(json.dumps(intent(value='reviewer.exe'))),reply('Initial observations; effects unproven.'),interpret])
    a=Assistant(s)
    try:
        first=a.ask('Suspected reviewer.exe activity')
        assert first['observations'] and first['reported_observations'][0]['status']=='not_assessable'
        eid=first['observations'][0]['evidence_id']
        timing=a.ask('Timing selection',selection=a.context()['suggestions'].index('process_timing')+1)
        assert any(f['timestamp_meaning'] for p in timing['observations'] for f in p['fields'])
        command=a.ask('What command?',structured=intent('command_line',eid=eid))
        assert 'reviewer.exe document' in json.dumps(command) and s.used['requests']==2
        answer=a.ask('What might that do?',structured=intent('interpret_evidence'))
        assert answer['status']=='unverified_interpretation' and s.used['requests']==3
        inspected=a.ask('Show originals',structured=intent('inspect_original'))
        assert inspected['observations'] and inspected['observations'][0]['fields']
        summary=a.ask('Summary',structured=intent('summary'))
        assert summary['narrative']=='Suspected reviewer.exe activity' and summary['consolidated']['observations']
        assert not s.closed and len(seen)==1 and 'unverified' in render(summary)
        assert s.workspace.engagement()['counts']['fields_possibly_disclosed']>0
    finally:s.close()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==before and s.worker.process.poll() is not None
    assert reconstruct(s.journal.path,tmp_path/'r1')==reconstruct(s.journal.path,tmp_path/'r2')
    assert len([e for e in events(s.journal.path) if e['kind']=='assistant_answer'])==6


def test_negative_coverage_no_auto_exploration(tmp_path):
    s,_,_=session_for(tmp_path,[]);a=Assistant(s)
    try:
        answer=a.ask('missing.exe',structured=intent(value='missing.exe'))
        assert answer['status']=='matching_evidence_not_found' and answer['coverage']
        assert not answer['observations'] and s.used['requests']==0
        assert 'absence' in render(answer) and not s.closed
        assert 'missing.exe' in render(answer) and 'Coverage is bounded' in render(answer)
        assert set(a.context()['suggestions'])=={'exploratory','summary','recommendations'}
    finally:s.close()


@pytest.mark.parametrize('bad',[{'intent':'shell'},{'entities':[dict(artifact='evtx',type='process',value='invented.exe',provenance='model')]},{'evidence_id':'forged'},{'time_reference':'tomorrow'},{'extra':'x'}])
def test_invalid_model_intents_never_dispatch(tmp_path,bad):
    proposal={**intent(),**bad}
    s,_,_=session_for(tmp_path,[reply(json.dumps(proposal))]);a=Assistant(s)
    try:
        answer=a.ask('What happened?')
        assert answer['service']=='clarification' and s.used['operations']==0
    finally:s.close()


def test_ambiguous_context_scope_and_parent(tmp_path):
    s,_,_=session_for(tmp_path,[]);a=Assistant(s)
    try:
        initial(a);assert len(a.context()['evidence_ids'])>1
        ambiguous=a.ask('Explain it',structured=intent('interpret_evidence'))
        assert ambiguous['status']=='ambiguous' and s.used['requests']==0
        parent=a.ask('Parent?',structured=intent('parent_process'))
        assert 'recorded parent' in render(parent) and parent['status']=='not_assessable'
        eid=a.context()['evidence_ids'][0]
        a.ask('Parent of selected record?',structured=intent('parent_process',eid=eid))
        command=a.ask('Its command?',structured=intent('command_line'))
        assert [p['evidence_id'] for p in command['observations']]==[eid]
        proposal=intent('process_timing');proposal['time_reference']='clarification'
        before=s.used['operations'];answer=a.ask('Outside this window',structured=proposal)
        assert answer['status']=='not_assessable' and s.used['operations']==before
    finally:s.close()


@pytest.mark.parametrize('kind',['activity_before','activity_after'])
def test_around_service_bounded(tmp_path,kind):
    s,_,_=session_for(tmp_path,[]);a=Assistant(s)
    try:
        first=initial(a);eid=first['observations'][0]['evidence_id']
        answer=a.ask('Nearby activity',structured=intent(kind,eid=eid))
        assert answer['service']==kind and answer['status'] in ('observations_returned','no_observations_returned','search_failed','search_unavailable','not_assessable')
        assert answer['limitations'] and s.used['requests']==0
    finally:s.close()


def test_budget_cancellation_and_prepared_not_disclosed(tmp_path,monkeypatch):
    s,_,_=session_for(tmp_path,[]);a=Assistant(s)
    try:
        initial(a)
        assert s.workspace.engagement()['counts']['fields_possibly_disclosed']==0
        def stop(*args,**kw):raise KeyboardInterrupt()
        monkeypatch.setattr(s.provider,'converse',stop)
        with pytest.raises(Paused,match='ANALYST_CANCELLED'):a.ask('What now?')
        assert s.used['uncertain_requests']==1 and a.context()['entities']
    finally:monkeypatch.undo();s.close()


def test_no_tool_transport_and_local_measurement(tmp_path):
    from scripts.diagnose_local_provider import MockEndpoint,wire,fixture_tokens,fixture_prompt
    from forensic_assistant.ai.backend import ModelBackend
    from scripts.diagnose_investigative_memory import synthetic_case
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    def respond(body):
        assert 'tools' not in body and 'tool_choice' not in body
        value=wire(reply(json.dumps(intent(value='reviewer.exe'))) if 'assistant-intent-v2' in body['messages'][0]['content'] else reply('Original observations, effects unconfirmed.'))
        n=fixture_tokens(fixture_prompt(body));value['usage']=dict(prompt_tokens=n,completion_tokens=40,total_tokens=n+40)
        return value
    path,sid,before=synthetic_case(tmp_path)
    with MockEndpoint(respond,tokenizer=True) as server:
        client=ModelBackend.local_conversation(server.endpoint,'synthetic')
        scope=authorize(path,[sid],'2020-01-01T00:00:00Z','2020-01-02T00:00:00Z',FAMILIES,'local','synthetic',{'output_tokens':2048},local=client.conversation_binding())
        s=Session(scope,client,lambda _:True)
        try:
            answer=Assistant(s).ask('Suspected reviewer.exe activity')
            assert answer['observations'] and len(server.calls)==2
            assert s.last_capacity['input_tokens']>0 and s.used['input_tokens']>0
            assert 'no_tools' in s.context_meter.parity  # First request establishes parity; no bypass.
        finally:s.close()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==before


def test_cli_assistant_selection():
    from forensic_assistant.cli import build_parser
    assert build_parser().parse_args(['investigation','chat','--mode','assistant']).mode=='assistant'
    assert build_parser().parse_args(['investigation','chat']).mode=='assistant'
    assert build_parser().parse_args(['investigation','chat','--mode','exploratory']).mode=='exploratory'


def test_cli_continues_until_exit(tmp_path):
    from scripts.diagnose_investigative_memory import synthetic_case
    from forensic_assistant.cli import build_parser
    from forensic_assistant.conversational_ai.cli import _run
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    path,sid,_=synthetic_case(tmp_path)
    args=build_parser().parse_args(['--db',str(path),'investigation','chat','--mode','assistant','--source',sid,'--start','2020-01-01T00:00:00Z','--end','2020-01-02T00:00:00Z'])
    reads=iter(['reviewer.exe','y','1','/summary','/exit']);written=[]
    provider=ScriptedProvider([reply(json.dumps(intent(value='reviewer.exe'))),reply('Observed matching commands; effects unconfirmed.')])
    assert _run(args,read=lambda _:next(reads),write=written.append,provider=provider)==0
    assert len(provider.calls)==2 and sum('Locard >' in line for line in written)==3
    assert any('Conversation ended' in line for line in written)


def test_new_indicator_not_silently_old_selection(tmp_path):
    s,_,_=session_for(tmp_path,[]);a=Assistant(s)
    try:
        initial(a)
        answer=a.ask('Command for nonexistent.exe',structured=intent('command_line',value='nonexistent.exe'))
        assert not answer['observations'] and answer['status']=='matching_evidence_not_found'
        assert not a.context()['evidence_ids']
        assert not a.ask('What command?',structured=intent('command_line'))['observations']
    finally:s.close()


def test_capacity_preserves_context_without_disclosure(tmp_path,monkeypatch):
    import forensic_assistant.conversational_ai.assistant as module
    s,_,_=session_for(tmp_path,[]);a=Assistant(s)
    try:
        first=initial(a);eid=first['observations'][0]['evidence_id']
        original=s.admit
        def limit(resource):
            if resource=='requests':raise Paused('RESOURCE_LIMIT')
            return original(resource)
        monkeypatch.setattr(s,'admit',limit)
        with pytest.raises(Paused,match='RESOURCE_LIMIT'):a.ask('Explain it',structured=intent('interpret_evidence',eid=eid))
        assert s.used['requests']==0 and s.workspace.engagement()['counts']['fields_possibly_disclosed']==0
        assert a.context()['narrative']
    finally:monkeypatch.undo();s.close()


@pytest.mark.parametrize('bad_first',[False,True])
def test_retained_assistant_diagnostic_with_mock(tmp_path,bad_first):
    from scripts.diagnose_local_provider import MockEndpoint,wire,fixture_prompt,fixture_tokens
    from scripts.diagnose_assistant import run
    from forensic_assistant.ai.backend import ModelBackend
    calls=[]
    def respond(body):
        calls.append(body)
        assert 'tools' not in body
        data=json.loads(body['messages'][1]['content']);q=data['question']
        if 'assistant-intent-v2' in body['messages'][0]['content']:
            if q in ('When was this process created?','What happened beforehand?','What happened afterward?'):
                kind={'When was this process created?':'process_timing','What happened beforehand?':'activity_before','What happened afterward?':'activity_after'}[q]
                value=dict(contract='assistant-intent-v2',intent=kind,candidate_ids=[],evidence_ref=data['selected'],clarification=None)
            elif 'appear intended' in q:
                value=dict(contract='assistant-intent-v2',intent='interpret_evidence',candidate_ids=[],evidence_ref=data['selected'],clarification=None)
            else:value=dict(contract='assistant-intent-v2',intent='corroborate_incident',candidate_ids=['C1'],evidence_ref=None,clarification=None)
            text='invalid classifier syntax' if bad_first and len(calls)==1 else json.dumps(value)
        else:
            assert 'reviewer.exe document' in json.dumps(body['messages'])
            text='Recorded document reference. Intended effects and maliciousness are unresolved.'
        result=wire(reply(text));n=fixture_tokens(fixture_prompt(body))
        result['usage']=dict(prompt_tokens=n,completion_tokens=20,total_tokens=n+20)
        return result
    with MockEndpoint(respond,tokenizer=True) as server:
        result=run(tmp_path,ModelBackend.local_conversation(server.endpoint,'synthetic'),live_progress=True)
        assert result['outcome']=='COMPLETED',result
        if bad_first:
            assert not result['checks']['initial_service'] and not result['checks']['corroborated']
            assert result['checks']['direct_search'] and result['checks']['complete_conversation'] and result['checks']['negative_corroboration']
        else:assert all(result['checks'].values()),result
        expected=7 if bad_first else 8  # Natural discovery and timing now include an interpretation.
        assert result['usage']['requests']==expected and len(server.calls)==expected
        assert (tmp_path/'conversation.txt').exists() and (tmp_path/'progress.txt').exists()


def test_recorded_parent_and_directional_neighbors(tmp_path):
    from scripts.diagnose_investigative_memory import synthetic_case
    from forensic_assistant.database.db import connect,insert_events
    from forensic_assistant.ingest.normalize import normalize,SECURITY
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    from forensic_assistant.conversational_ai.service import Session
    path,sid,_=synthetic_case(tmp_path);db=connect(path)
    for n,(name,stamp) in enumerate([('prior.exe','12:00:00'),('child.exe','12:01:00'),('later.exe','12:02:00')],20):
        xml=f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{SECURITY}"/><EventID>4688</EventID><Channel>Security</Channel><Computer>synthetic-workstation</Computer><TimeCreated SystemTime="2020-01-01T{stamp}Z"/></System><EventData><Data Name="NewProcessName">{name}</Data><Data Name="CommandLine">{name} --fixture</Data><Data Name="ParentProcessName">explorer.exe</Data><Data Name="ProcessId">500</Data></EventData></Event>'
        insert_events(db,[normalize(xml,'a'*64,'synthetic.evtx',n)])
    db.commit();db.close();before=hashlib.sha256(path.read_bytes()).hexdigest()
    p=ScriptedProvider([]);scope=authorize(path,[sid],'2020-01-01T00:00:00Z','2020-01-02T00:00:00Z',FAMILIES,p.provider_name,p.model_name,{})
    s=Session(scope,p,lambda _:True);a=Assistant(s)
    try:
        first=a.ask('child.exe',structured=intent(value='child.exe'));eid=first['observations'][0]['evidence_id']
        parent=a.ask('Parent?',structured=intent('parent_process',eid=eid))
        assert any(f['value']=='explorer.exe' for p in parent['observations'] for f in p['fields'])
        for kind,expected in [('activity_before','12:00:00'),('activity_after','12:02:00')]:
            answer=a.ask('Nearby',structured=intent(kind,eid=eid))
            assert answer['observations'],answer
            assert all(expected in t['timestamp_utc'] for row in answer['observations'] for t in row['directional_timestamps'])
            # Restore explicit anchor context after viewing neighbors, via existing original selection.
            context=a.context();context['evidence_ids']=[eid];a.save(context)
        assert s.used['requests']==0
    finally:s.close()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==before


def test_prepared_packet_capacity_no_exposure(tmp_path):
    from forensic_assistant.conversational_ai.assistant_io import operation,infer
    s,_,_=session_for(tmp_path,[],{'request_bytes':1000})
    try:
        found=operation(s,'search_evidence',dict(artifact='evtx',limit=1))
        page=operation(s,'preliminary_original',dict(evidence_id=found['records'][0]['evidence_id'],limit=40))
        with pytest.raises(Paused,match='CONTEXT_CAPACITY'):infer(s,'interpretation','Explain',{'question':'Meaning'},[page])
        assert s.used['requests']==0 and s.workspace.engagement()['counts']['fields_possibly_disclosed']==0
    finally:s.close()
    assert any(e['kind']=='assistant_evidence' for e in events(s.journal.path))


def test_unrequested_model_tools_never_execute(tmp_path):
    from test_conversational_ai import call
    s,_,_=session_for(tmp_path,[reply(calls=[call('search_evidence',dict(artifact='evtx'))])])
    try:
        with pytest.raises(ValueError,match='cannot invoke tools'):Assistant(s).ask('What happened?')
        assert s.used['operations']==0 and s.used['requests']==1
    finally:s.close()
