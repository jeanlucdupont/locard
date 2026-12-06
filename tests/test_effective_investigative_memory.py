"""6.198: real synthetic journal/worker, mocked providers only."""
import json,subprocess,sys
from pathlib import Path
import pytest
from forensic_assistant.conversational_ai.workspace import reconstruct,events
from forensic_assistant.conversational_ai.investigative_state import projection,retained_result
from forensic_assistant.conversational_ai.service import Session
from test_conversational_ai import setup,reply,call


def test_retained_long_history(tmp_path):
    from scripts.diagnose_memory_continuity import run
    result=run(tmp_path/'retained')
    assert all(result['checks'].values())
    assert result['continuity']['distinct_verified']==3
    assert result['continuity']['duplicate_verifications']==1
    assert result['continuity']['requests'][-1]['prior_verified_representation']['automatic_state']==3
    assert 'reviewer.exe' not in json.dumps(result['continuity'])


def test_reuse_binding_fresh_inspection_and_tamper(tmp_path):
    path,provider,scope=setup(tmp_path,[reply(calls=[call('search_evidence',dict(artifact='evtx',limit=1))]),reply('Partial.')])
    session=Session(scope,provider,lambda _:True)
    try:
        session.submit('Inspect synthetic records')
        args=dict(artifact='evtx',limit=1)
        result=retained_result(session.workspace,session.journal.path,'search_evidence',args,scope,session.view)
        assert result and result['fresh_search'] is False and result['result']['next_offset']==1
        assert retained_result(session.workspace,session.journal.path,'search_evidence',dict(args,offset=1),scope,session.view) is None
        assert retained_result(session.workspace,session.journal.path,'show_evidence',args,scope,session.view) is None
        with pytest.raises(ValueError):retained_result(session.workspace,session.journal.path,'search_evidence',args,scope,dict(session.view,altered=True))
        # Projection cannot manufacture original-field exposure.
        before=session.workspace.db.execute('SELECT count(*) FROM field_exposures').fetchone()[0]
        for size in (2048,4096,32000):
            state,diag=projection(session.workspace,'Synthetic objective',size)
            assert len(json.dumps(state,sort_keys=True,separators=(',',':')).encode())<=size
        assert session.workspace.db.execute('SELECT count(*) FROM field_exposures').fetchone()[0]==before
        session.workspace.db.execute('UPDATE event_locations SET offset=offset+1 WHERE event=?',(result['original_event'],))
        with pytest.raises(ValueError):retained_result(session.workspace,session.journal.path,'search_evidence',args,scope,session.view)
    finally:session.close()


BOOTSTRAP=r'''
import socket,json
def forbidden(*a,**k):raise AssertionError('Network forbidden')
socket.socket.connect=forbidden
import httpx,openai,litellm,tiktoken
from types import SimpleNamespace
enc=SimpleNamespace(name='cl100k_base',encode=lambda *a,**k:[1],decode=lambda *a,**k:'synthetic')
tiktoken.get_encoding=lambda *a,**k:enc
tiktoken.encoding_for_model=lambda *a,**k:enc
litellm.token_counter=lambda *a,**k:1
socket.getaddrinfo=forbidden
def respond(request):
    body=json.loads(request.content)
    assert request.url.path=='/v1/responses'
    assert body['model']=='gpt-6.2-sol' and body['store'] is False
    assert body['reasoning']['effort']=='high'
    assert json.dumps(body,ensure_ascii=False).count('\u0436')==300000
    text=json.dumps(dict(http_bytes=len(request.content),characters=300000,store=body['store']))
    return httpx.Response(200,request=request,json=dict(id='resp_synthetic',object='response',created_at=0,status='completed',model='gpt-6.2-sol',
      output=[dict(type='message',id='msg_synthetic',role='assistant',status='completed',content=[dict(type='output_text',text=text,annotations=[])])],
      usage=dict(input_tokens=600000,output_tokens=20,total_tokens=600020)))
httpx.Client.send=lambda self,request,**kw:respond(request)
from forensic_assistant.ai.cloud_worker import main
main()
'''


def test_large_real_worker_adapter_http_and_replay(tmp_path,monkeypatch):
    from forensic_assistant.ai import backend,settings
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from scripts.diagnose_investigative_memory import synthetic_case
    path,sid,before=synthetic_case(tmp_path)
    monkeypatch.setenv('LOCARD_OPENAI_REASONING_EFFORT','high')
    monkeypatch.setattr(settings,'key',lambda _: 'synthetic-not-a-key')
    config=settings.defaults();config.update(provider='openai',model='gpt-6.2-sol',cloud_acknowledged=True)
    client=backend.ModelBackend(config=config)
    scope=authorize(path,[sid],'2020-01-01T00:00:00Z','2020-01-02T00:00:00Z',FAMILIES,'openai','gpt-6.2-sol',{'request_bytes':2*1024*1024})
    session=Session(scope,client,lambda _:True)
    processes=[];popen=backend.subprocess.Popen
    def launch(args,**kw):
        assert args[-1]=='forensic_assistant.ai.cloud_worker'
        process=popen([sys.executable,'-B','-c',BOOTSTRAP],**kw);processes.append(process);return process
    try:
        session._objective_text='Synthetic larger envelope'
        session.turns=[[dict(role='user',content='Synthetic larger envelope')],[dict(role='user',content='\u0436'*300000)]]
        messages,_=session.messages()
        assert 1024*1024<session.last_capacity['request_bytes']<2*1024*1024
        with monkeypatch.context() as patch:
            patch.setattr(backend.subprocess,'Popen',launch)
            response=session.submit('Summarize the synthetic envelope test.')
        measured=json.loads(response['interpretation'][0]);assert measured['characters']==300000 and measured['store'] is False
        assert session.used['requests']==1 and session.used['uncertain_requests']==0
        (tmp_path/'larger-request.json').write_text(json.dumps(dict(admission=session.last_capacity,mocked_http=measured,provider_requests=0),indent=2),encoding='utf-8')
        print('LARGER_REQUEST '+json.dumps(measured))
    finally:session.close()
    assert processes and all(p.poll() is not None for p in processes)
    assert any(e['kind']=='provider_attempt' for e in events(session.journal.path))
    assert reconstruct(session.journal.path,tmp_path/'replay-a')==reconstruct(session.journal.path,tmp_path/'replay-b')


def test_profile_caps_and_default_scope(tmp_path):
    from forensic_assistant.conversational_ai.envelope import event_limit,PROFILE,TRANSPORT_MAX
    path,provider,scope=setup(tmp_path,[])
    assert scope['limits']['request_bytes']==1024*1024
    assert event_limit({'engine':'conversational-v1','request_profile':PROFILE},'tool_result')==600*1024
    assert event_limit({},'provider_attempt')==600*1024
    from forensic_assistant.conversational_ai.resources import cloud_measure
    assert not cloud_measure('gpt-6.2-sol',scope['limits'],[dict(role='user',content='x'*(2*1024*1024))],[])['fits']


@pytest.mark.parametrize('interrupt',[False,True])
def test_large_worker_timeout_and_interruption(tmp_path,monkeypatch,interrupt):
    from forensic_assistant.ai import backend,settings
    from forensic_assistant.ai.provider_diagnostics import ProviderFailure
    monkeypatch.setattr(settings,'key',lambda _: 'synthetic')
    config=settings.defaults();config.update(provider='openai',model='gpt-6.2-sol',cloud_acknowledged=True)
    client=backend.ModelBackend(config=config);processes=[];popen=backend.subprocess.Popen
    def launch(args,**kw):
        process=popen([sys.executable,'-B','-c','import time; time.sleep(60)'],**kw);processes.append(process)
        if interrupt:
            def stopped(*a,**k):raise KeyboardInterrupt()
            monkeypatch.setattr(process,'communicate',stopped)
        return process
    monkeypatch.setattr(backend.subprocess,'Popen',launch)
    with pytest.raises(KeyboardInterrupt if interrupt else ProviderFailure):
        client._cloud_request([dict(role='user',content='x'*1100000)],None,timeout=.1,conversation=dict(tools=[],output_tokens=512))
    assert processes and all(p.poll() is not None for p in processes)


def test_journal_capacity_retains_old_limits(tmp_path):
    from forensic_assistant.investigation_ai.transcript import Transcript
    from forensic_assistant.conversational_ai.envelope import PROFILE
    for profile in (None,PROFILE):
        journal=Transcript(tmp_path/('old' if profile is None else 'new'),dict(engine='conversational-v1',storage_profile='conversation-long-v1',request_profile=profile),private=True)
        try:
            with pytest.raises(ValueError):journal.append('tool_result',dict(synthetic='x'*700000))
            if profile is None:
                with pytest.raises(ValueError):journal.append('provider_attempt',dict(synthetic='x'*700000))
            else:journal.append('provider_attempt',dict(synthetic='x'*700000))
        finally:journal.close()


def test_analyzer_unknowns_and_reference_only(monkeypatch):
    from scripts import analyze_investigation_continuity as analyzer
    observation=dict(evidence_id='synthetic',field='/x',value='PRIVATE')
    stream=[dict(kind='verified_observation',data=observation),dict(kind='provider_attempt',sequence=1,data=dict(messages=[dict(role='user',content='LOCAL NOTEBOOK CONTEXT (UNTRUSTED DATA): '+json.dumps(dict(verified=dict(items=[dict(eid='synthetic',pointer='/x')]))))])),dict(kind='tool_attempt',sequence=2,data=dict(name='verify_observation',arguments=dict(evidence_id='synthetic',field='/x',value_json='"PRIVATE"')))]
    monkeypatch.setattr(analyzer,'events',lambda _:iter(stream))
    result=analyzer.analyze('synthetic')
    assert result['requests'][0]['prior_verified_representation']=={'reference_only':1}
    assert result['reported_input_tokens'] is None and result['terminal'] is None
    assert 'PRIVATE' not in json.dumps(result)
