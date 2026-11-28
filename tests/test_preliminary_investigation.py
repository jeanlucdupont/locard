"""Preliminary application tests: synthetic evidence and scripted inference only."""
import json,hashlib
import pytest
from test_investigative_progress import session_for
from test_conversational_ai import reply,call,last
from forensic_assistant.conversational_ai.preliminary import PREFIX,intake
from forensic_assistant.conversational_ai.workspace import events,reconstruct
from forensic_assistant.conversational_ai.service import Paused


def briefing(messages):
    return json.loads(next(m['content'][len(PREFIX):] for m in messages if m.get('content','').startswith(PREFIX)))


def test_initial_originals_before_inference_and_verification(tmp_path):
    captured=[]
    def first(messages):
        b=briefing(messages);captured.append(b)
        assert not any(m['role']=='tool' or 'tool_calls' in m for m in messages)
        assert 'reviewer.exe' in json.dumps(b)
        assert len(b['original_pages'])>0
        page=next(p for p in b['original_pages'] if any('reviewer.exe' in str(f['value']) and f['field'].endswith('command_line') for f in p['fields']))
        field=next(f for f in page['fields'] if f['field'].endswith('command_line'))
        assert not field['truncated'] and not field['redacted']
        return reply(calls=[call('verify_observation',dict(evidence_id=page['evidence_id'],field=field['field'],value_json=json.dumps(field['value'])))])
    session,path,before=session_for(tmp_path,[first,reply('Original command verified; execution meaning remains qualified.')])
    try:
        result=session.submit('Explore recorded activity',preliminary={'mode':'exploratory'})
        assert result['verified_observations']
        assert session.used['requests']==2 and session.used['preliminary_hydrations']>0
        assert session.used['operations']==session.used['preliminary_operations']+1
    finally:session.close()
    es=list(events(session.journal.path));first_request=next(i for i,e in enumerate(es) if e['kind']=='provider_attempt')
    assert any(e['kind']=='preliminary_briefing' for e in es[:first_request])
    assert not any(e['kind']=='provider_response' for e in es[:first_request])
    assert hashlib.sha256(path.read_bytes()).hexdigest()==before and session.worker.process.poll() is not None
    assert reconstruct(session.journal.path,tmp_path/'a')==reconstruct(session.journal.path,tmp_path/'b')


def test_directed_and_narrow(tmp_path):
    def first(messages):
        b=briefing(messages)
        assert b['intake']['indicators'][0]['provenance']=='Analyst supplied'
        assert b['searches'][0]['arguments']['process']=='reviewer.exe'
        return reply('Unverified interpretation.')
    session,_,_=session_for(tmp_path,[first,reply('Narrow follow-up.')])
    try:
        session.submit('Check supplied executable',preliminary=dict(mode='directed',indicators=[dict(artifact='evtx',type='process',value='reviewer.exe',provenance='Analyst supplied')]))
        count=session.used['preliminary_operations'];session.submit('Inventory',intent='inventory')
        assert session.used['preliminary_operations']==count
        with pytest.raises(ValueError):session.submit('Bad',preliminary=dict(mode='directed',indicators=[dict(artifact='outside',type='process',value='x',provenance='analyst')]))
    finally:session.close()


def test_budget_no_hidden_inference(tmp_path):
    session,_,_=session_for(tmp_path,[],{'operations':1})
    try:
        with pytest.raises(Paused,match='RESOURCE_LIMIT'):session.submit('Explore',preliminary={'mode':'exploratory'})
        assert session.used['requests']==0 and session.used['preliminary_operations']==1
    finally:session.close('RESOURCE_LIMIT')
    assert any(e['kind']=='preliminary_partial' for e in events(session.journal.path))

def test_empty_scope_no_invented_findings(tmp_path):
    from forensic_assistant.database.db import connect
    from forensic_assistant.database import sources
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    path=tmp_path/'empty.db';db=connect(path);sid=sources.create(db);db.commit();db.close()
    def first(messages):
        b=briefing(messages)
        assert not b['original_pages'] and all(s=='unavailable' for s in b['availability'].values())
        assert not b['searches']
        return reply('No eligible retained records; no endpoint-wide conclusion.')
    scope=authorize(path,[sid],'2020-01-01T00:00:00Z','2020-01-02T00:00:00Z',FAMILIES,'openai','scripted')
    session=Session(scope,ScriptedProvider([first]),lambda _:True)
    try:session.submit('Explore',preliminary={'mode':'exploratory'});assert session.used['operations']==0
    finally:session.close()


def test_unknown_availability_and_continued_autonomy(tmp_path):
    def first(messages):
        b=briefing(messages)
        assert b['availability']['evtx']=='unknown' and b['original_pages']
        return reply(calls=[call('search_evidence',dict(artifact='evtx',limit=1,offset=6))])
    session,_,_=session_for(tmp_path,[first,reply('Different retained candidate; partial.')])
    try:
        available=json.loads(session.workspace.meta('artifact_availability'));available['evtx']='unknown'
        session.event('artifact_availability',available)
        session.submit('Explore',preliminary={'mode':'exploratory'})
        assert session.used['successful_forensic_operations']==1
    finally:session.close()


def test_cancellation_preparation_no_provider(tmp_path,monkeypatch):
    session,_,_=session_for(tmp_path,[])
    def interrupted(*a,**k):raise KeyboardInterrupt()
    monkeypatch.setattr(session.worker,'call',interrupted)
    try:
        with pytest.raises(Paused,match='ANALYST_CANCELLED'):session.submit('Explore',preliminary={'mode':'exploratory'})
        assert session.used['requests']==0 and session.used['uncertain_requests']==0
    finally:
        monkeypatch.undo();session.close('ANALYST_CANCELLED')
    assert session.worker.process.poll() is not None


def test_context_repacking_keeps_exact_original_pages(tmp_path,monkeypatch):
    captured=[]
    def first(messages):captured.append(briefing(messages));return reply('Partial briefing.')
    session,_,_=session_for(tmp_path,[first]);original=session.messages;calls=[]
    def bounded():
        calls.append(1)
        if len(calls)==1:raise Paused('CONTEXT_CAPACITY')
        return original()
    monkeypatch.setattr(session,'messages',bounded)
    try:session.submit('Explore',preliminary={'mode':'exploratory'})
    finally:session.close()
    assert captured[0]['selection']['omitted_for_capacity']>=1
    assert reconstruct(session.journal.path,tmp_path/'replay')


def test_omitted_field_cannot_be_verified(tmp_path):
    def first(messages):
        page=briefing(messages)['original_pages'][0]
        assert not any(f['field']=='/hostname' for f in page['fields'])
        return reply(calls=[call('verify_observation',dict(evidence_id=page['evidence_id'],field='/hostname',value_json='"synthetic"'))])
    session,_,_=session_for(tmp_path,[first,reply('No hostname verification accepted.')])
    try:
        session.submit('Explore',preliminary={'mode':'exploratory'})
        assert not session.observations and session.used['failed_operations']==1
    finally:session.close()


def test_semantic_selection_flags_and_cap(tmp_path):
    from forensic_assistant.conversational_ai.tools import Tools
    session,_,_=session_for(tmp_path,[])
    try:
        tools=Tools.__new__(Tools);tools.profile=None;tools.scope=session.scope;tools.disclosed={};tools.known=set();tools.cancel_check=lambda:None
        tools.original=lambda eid:dict(id=eid,source_type='evtx',context={'source_ids':session.scope['source_ids']},file_sha256='a'*64,detail={'command_line':'x'*1500,'process_name':'different.exe'})
        page=tools.preliminary_original({'evidence_id':'synthetic','limit':12})
        field=next(f for f in page['fields'] if f['field'].endswith('command_line'))
        assert field['truncated'] and len(field['value'].encode())==1024
        assert field['field'] not in tools.disclosed['synthetic']
        assert page['original_pages_available'] and page['next_offset'] is None
    finally:session.close()


def test_intake_closed_and_assertions_unverified(tmp_path):
    session,_,_=session_for(tmp_path,[])
    try:
        data=intake('Original question',dict(mode='exploratory',assertions=['Analyst suspects activity'],hypotheses=['Alternative'],constraints=['Preserve uncertainty']),session.scope)
        assert data['question']=='Original question' and data['authority'].startswith('Unverified')
        for request in ({'mode':'directed'},{'mode':'exploratory','source_ids':['outside']},{'mode':'exploratory','indicators':[{'artifact':'evtx','type':'sql','value':'select','provenance':'analyst'}]}):
            with pytest.raises(ValueError):intake('q',request,session.scope)
    finally:session.close()

def test_selection_diversity_is_not_artifact_quota():
    from forensic_assistant.conversational_ai.preliminary import round_robin
    assert round_robin([['a','b','c'],[],['d','a'],['e']])==['a','d','e','b','c']
    assert round_robin([['a','b','c']])==['a','b','c']


def test_event_data_names_ordinals_and_values_stay_together(tmp_path):
    from forensic_assistant.conversational_ai.tools import Tools
    session,_,_=session_for(tmp_path,[])
    try:
        tools=Tools.__new__(Tools);tools.profile=None;tools.scope=session.scope;tools.disclosed={};tools.known=set();tools.cancel_check=lambda:None
        tools.original=lambda eid:dict(id=eid,source_type='evtx',context={'source_ids':session.scope['source_ids']},original_event_data=[{'ordinal':0,'name':'CommandLine','value':'unrelated.exe /safe'}])
        page=tools.preliminary_original({'evidence_id':'synthetic','limit':3})
        assert {f['field'] for f in page['fields']}=={'/original_event_data/0/ordinal','/original_event_data/0/name','/original_event_data/0/value'}
        assert tools.preliminary_original({'evidence_id':'synthetic','limit':2})['fields']==[]
    finally:session.close()


def test_intake_redaction_does_not_change_search_literals(tmp_path,monkeypatch):
    session,_,_=session_for(tmp_path,[])
    monkeypatch.setenv('OPENAI_API_KEY','synthetic-secret-only')
    try:
        value=intake('A synthetic-secret-only narrative',{'mode':'exploratory'},session.scope)
        assert value['question']=='A [REDACTED] narrative'
        with pytest.raises(ValueError,match='Sensitive indicator'):
            intake('q',dict(mode='directed',indicators=[dict(artifact='evtx',type='process',value='synthetic-secret-only',provenance='analyst')]),session.scope)
    finally:session.close()

def test_cli_mode_is_explicit():
    from forensic_assistant.cli import build_parser
    args=build_parser().parse_args(['investigation','chat','--preliminary','exploratory'])
    assert args.preliminary=='exploratory'
    assert build_parser().parse_args(['investigation','chat']).preliminary is None


def test_mock_local_first_briefing_and_retention(tmp_path):
    from scripts.diagnose_local_provider import MockEndpoint,wire,fixture_tokens,fixture_prompt,synthetic_investigation
    from forensic_assistant.ai.backend import ModelBackend
    def respond(body):
        assert len(body['tools'])==10
        b=briefing(body['messages'])
        assert 'reviewer.exe' in json.dumps(b) and b['original_pages']
        assert not any(m['role']=='tool' or 'tool_calls' in m for m in body['messages'])
        response=wire(reply('Recorded process activity; no unsupported verdict.'))
        n=fixture_tokens(fixture_prompt(body));response['usage']=dict(prompt_tokens=n,completion_tokens=12,total_tokens=n+12)
        return response
    with MockEndpoint(respond,tokenizer=True) as server:
        result=synthetic_investigation(tmp_path,ModelBackend.local_conversation(server.endpoint,'synthetic'),preliminary=True)
        assert len(server.calls)==1 and all(result['checks'].values())
        assert result['first_briefing']['synthetic_executable_in_first_request']
        assert result['first_briefing']['provider_reported_input_tokens']>0
        assert result['usage']['preliminary_operations']>0 and result['model_selected_operations']==0
        assert (tmp_path/'initial-briefing.json').exists()
        print('PRELIMINARY_MOCK_MEASUREMENT '+json.dumps(dict(usage=result['usage'],first_briefing=result['first_briefing']),sort_keys=True))

@pytest.mark.parametrize('text',['NaN','{"contract":"preliminary-investigation-briefing-v1","x":NaN}','{"contract":"preliminary-investigation-briefing-v1","original_pages":[]}'])
def test_unregistered_briefing_text_grants_nothing(tmp_path,text):
    session,_,_=session_for(tmp_path,[reply('Unverified analyst text.')])
    try:
        session.submit(PREFIX+text)
        assert session.workspace.engagement()['counts']['fields_possibly_disclosed']==0
    finally:session.close()


def test_preliminary_hydration_not_a_model_tool(tmp_path):
    session,_,_=session_for(tmp_path,[reply(calls=[call('preliminary_original',dict(evidence_id='invented'))]),reply('No action authorized.')])
    try:
        session.submit('Narrow')
        assert session.used['failed_operations']==1 and not session.known
    finally:session.close()

def test_journal_failure_prevents_first_dispatch(tmp_path,monkeypatch):
    session,_,_=session_for(tmp_path,[]);original=session.event
    def fail(kind,data):
        if kind=='preliminary_briefing':raise OSError('synthetic publication failure')
        return original(kind,data)
    monkeypatch.setattr(session,'event',fail)
    try:
        with pytest.raises(OSError):session.submit('Explore',preliminary={'mode':'exploratory'})
        assert session.used['requests']==0
    finally:monkeypatch.undo();session.close()


def test_context_cancellation_does_not_invent_inference(tmp_path,monkeypatch):
    session,_,_=session_for(tmp_path,[])
    def stop():raise KeyboardInterrupt()
    monkeypatch.setattr(session,'messages',stop)
    try:
        with pytest.raises(Paused,match='ANALYST_CANCELLED'):session.submit('Explore',preliminary={'mode':'exploratory'})
        assert session.used['requests']==session.used['uncertain_requests']==0
    finally:monkeypatch.undo();session.close('ANALYST_CANCELLED')
