"""Provider-free resource admission and forensic disclosure regression fixtures."""
import json
from types import SimpleNamespace
import pytest
from forensic_assistant.conversational_ai import resources
from forensic_assistant.conversational_ai.contracts import DEFAULTS
from forensic_assistant.conversational_ai.cloud_context import build

@pytest.fixture(autouse=True)
def offline(monkeypatch):monkeypatch.setattr(resources,'offline_encoding',lambda:None)

def test_documented_and_unknown_capacity():
    assert resources.capabilities('gpt-6.2-sol')['input_tokens']==922000
    assert resources.capabilities('gpt-6.2-sol')['context_tokens']==1050000
    assert resources.request_capacity('gpt-6.2-sol',DEFAULTS)[:2]==(262144,8192)
    assert 'fallback' in resources.model_capacity('unregistered-synthetic')[2]

def test_independent_token_and_byte_limits(monkeypatch):
    messages=[dict(role='user',content='a'*150000)]
    measured=resources.cloud_measure('gpt-6.2-sol',DEFAULTS,messages,[])
    assert measured['fits'] and measured['method']=='conservative_utf8_byte_token_fallback'
    assert resources.cloud_measure('gpt-6.2-sol',{**DEFAULTS,'request_bytes':100000},messages,[])['reason']=='request_bytes'
    assert resources.cloud_measure('unregistered-synthetic',DEFAULTS,messages,[])['reason']=='model_tokens'
    monkeypatch.setattr(resources,'offline_encoding',lambda:SimpleNamespace(encode=lambda text,**kw:[1]*100))
    estimate=resources.cloud_measure('gpt-6.2-sol',DEFAULTS,messages,[])
    assert estimate['input_tokens']==100 and estimate['uncertainty_tokens']==20
    assert resources.usage_comparison(estimate,{'prompt_tokens':110})['difference']==10

def exchange(size=15000):
    call=dict(id='synthetic',type='function',function=dict(name='show_evidence',arguments='{"evidence_id":"synthetic-eid"}'))
    raw=dict(evidence_id='synthetic-eid',fields=[dict(field='/text',value='a'*size,truncated=False,redacted=False)],limitations=['Synthetic original qualification'])
    return [dict(role='assistant',content='',tool_calls=[call]),dict(role='tool',tool_call_id='synthetic',content=json.dumps(raw))]

def test_large_exchange_atomic_reference_projection():
    block=exchange();original=json.dumps(block)
    messages,selected,decision=build('gpt-6.2-sol',{**DEFAULTS,'request_bytes':5000},[],[dict(role='user',content='Question')],[block],[])
    assert decision['fits'] and decision['result_reductions']
    assert json.dumps(block)==original
    assert messages[1]==block[0] and messages[2]['tool_call_id']=='synthetic'
    reduced=json.loads(messages[2]['content'])
    assert reduced['records']==[{'evidence_id':'synthetic-eid'}]
    assert 'fields' not in reduced and 'not complete' in reduced['coverage']
    assert 'a'*100 not in messages[2]['content']

def test_mandatory_and_native_continuation_unavoidable_pause():
    messages,_,decision=build('gpt-6.2-sol',{**DEFAULTS,'request_bytes':1000},[dict(role='system',content='x'*2000)],[],[],[])
    assert not decision['fits'] and decision['blocking_component']=='mandatory_envelope'
    block=exchange();block[0]['content']='x'*10000
    _,_,decision=build('gpt-6.2-sol',{**DEFAULTS,'request_bytes':2000},[],[],[block],[])
    assert not decision['fits'] and decision['blocking_component']=='latest_required_exchange'

def test_whole_exchange_consolidation_and_preliminary_retention():
    brief=[dict(role='user',content='LOCARD PRELIMINARY BRIEFING synthetic original references')]
    blocks=[brief,[dict(role='assistant',content='x'*12000)],exchange(100)]
    messages,_,decision=build('gpt-6.2-sol',{**DEFAULTS,'request_bytes':5000},[],[dict(role='user',content='Original question')],blocks,[])
    assert decision['fits'] and decision['history_omitted']==1
    assert brief[0] in messages and messages[-1]==blocks[-1][-1]

def test_normal_close_does_not_hide_capacity_pause(monkeypatch):
    from scripts import investigation_baseline_metrics as metrics
    stream=[dict(sequence=0,kind='analyst_message',data={}),dict(kind='paused',data=dict(reason='CONTEXT_CAPACITY')),
        dict(kind='terminal',data=dict(termination='COMPLETED',cleanup_confirmed=True,read_view_confirmed=True,usage={}))]
    monkeypatch.setattr(metrics,'events',lambda _:iter(stream))
    outcome=metrics.summarize('synthetic')['investigation_outcome']
    assert outcome['last_execution']=='paused' and outcome['known_incomplete']
    assert outcome['investigator_ended_session'] is None and outcome['normal_session_close']
    assert not outcome['final_model_response_in_last_turn']
    assert outcome['terminal_session_status']=='COMPLETED'

def test_reduced_fields_never_acquire_verification_authority(tmp_path,monkeypatch):
    from test_conversational_ai import setup,reply,call
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.workspace import signature
    from forensic_assistant.conversational_ai.cloud_context import reduce_result
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path))
    path,provider,scope=setup(tmp_path,[])
    with_session=Session(scope,provider,lambda _:True)
    try:
        s=with_session
        result=s.worker.call('search_evidence',dict(artifact='evtx',limit=1))['result'];eid=result['records'][0]['evidence_id']
        s.known.add(eid)
        s.event('tool_attempt',dict(operation_id='synthetic-search',name='search_evidence',arguments=dict(artifact='evtx')))
        s.event('tool_result',dict(operation_id='synthetic-search',name='search_evidence',arguments=dict(artifact='evtx'),result=result))
        page=s.worker.call('show_evidence',dict(evidence_id=eid,limit=40))['result']
        s.event('tool_attempt',dict(operation_id='synthetic-show',name='show_evidence',arguments=dict(evidence_id=eid)))
        s.event('tool_result',dict(operation_id='synthetic-show',name='show_evidence',arguments=dict(evidence_id=eid),result=page))
        # Force a recovery reference without ever dispatching the complete page.
        page_message=dict(role='tool',tool_call_id='synthetic',content=json.dumps(page))
        reduced=reduce_result(page_message,dict(function={'name':'show_evidence','arguments':json.dumps({'evidence_id':eid})}))
        assert reduced!=page_message
        s.event('provider_attempt',dict(messages=[reduced]))
        assert s.workspace.db.execute('SELECT count(*) FROM field_exposures').fetchone()[0]==0
        assert s.workspace.db.execute('SELECT count(*) FROM disclosures').fetchone()[0]==1
        s.event('provider_attempt',dict(messages=[page_message]))
        assert s.workspace.db.execute('SELECT count(*) FROM field_exposures').fetchone()[0]>0
    finally:with_session.close()


def test_transcript_loader_small_reads_and_integrity(tmp_path,monkeypatch):
    from pathlib import Path
    from forensic_assistant.investigation_ai.transcript import Transcript,load
    transcript=Transcript(tmp_path/'journals',dict(engine='conversational-v1',storage_profile='conversation-long-v1'),private=True)
    transcript.append('synthetic',{'text':'x'*100000});transcript.finish({'termination':'COMPLETED'});transcript.close()
    original=Path.open;sizes=[]
    class Reader:
        def __init__(self,stream):self.stream=stream
        def __enter__(self):return self
        def __exit__(self,*args):self.stream.close()
        def read(self,size):
            sizes.append(size);assert 0<size<=65536
            return self.stream.read(size)
    def opened(path,*args,**kwargs):
        stream=original(path,*args,**kwargs)
        return Reader(stream) if path.name=='events.jsonl' and args==('rb',) else stream
    monkeypatch.setattr(Path,'open',opened)
    manifest,events=load(tmp_path/'journals',transcript.id)
    assert events[0]['data']['text']=='x'*100000 and sizes
    with original(transcript.path/'events.jsonl','r+b') as file:
        raw=file.read();file.seek(0);file.write(raw.replace(b'xxx',b'yyy',1))
    with pytest.raises(ValueError,match='integrity'):load(tmp_path/'journals',transcript.id)


def test_cache_loader_never_downloads(monkeypatch,tmp_path):
    import socket
    resources.offline_encoding.cache_clear() if hasattr(resources.offline_encoding,'cache_clear') else None
    # Obtain the real cached-loader function despite the autouse admission stub.
    import importlib
    namespace={'__name__':resources.__name__,'__package__':resources.__package__}
    from pathlib import Path
    exec(compile(Path(resources.__file__).read_text(),resources.__file__,'exec'),namespace)
    monkeypatch.setenv('TIKTOKEN_CACHE_DIR',str(tmp_path))
    monkeypatch.setattr(socket.socket,'connect',lambda *a,**k:pytest.fail('network forbidden'))
    assert namespace['offline_encoding']() is None


def test_repeated_argument_failure_pause_and_analyst_recovery(tmp_path,monkeypatch):
    from test_conversational_ai import setup,reply,call
    from forensic_assistant.conversational_ai.service import Session,Paused
    from forensic_assistant.conversational_ai.workspace import events
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path))
    steps=[reply(calls=[call('search_evidence',dict(artifact='invented'))]) for _ in range(3)]+[reply('Scoped answer, not forensic proof.')]
    path,provider,scope=setup(tmp_path,steps)
    before=path.read_bytes();session=Session(scope,provider,lambda _:True)
    try:
        with pytest.raises(Paused,match='REPEATED_TOOL_FAILURE'):session.submit('Synthetic request')
        assert session.used['requests']==3 and not session.suspended
        result=session.submit('Stop that attempt; explain the limitation.',intent='narrow')
        assert result['interpretation']==['Scoped answer, not forensic proof.']
    finally:session.close()
    failures=[e['data'] for e in events(session.journal.path) if e['kind']=='tool_failure']
    assert len(failures)==3 and all(f['attribution']['category']=='model_behavior' for f in failures)
    assert path.read_bytes()==before


@pytest.mark.parametrize('reason,details,category',[
    ('CONTEXT_CAPACITY',{},'application_restriction'),('RESOURCE_LIMIT',{},'investigator_constraint'),
    ('PROVIDER_FAILURE',{'category':'rate_limited'},'provider_limitation'),
    ('TOOL_FAILURE',{'stage':'argument_validation'},'model_behavior'),
    ('TOOL_FAILURE',{'code':'EVIDENCE_INTEGRITY'},'security_or_integrity_refusal'),
    ('FORENSIC_COVERAGE',{},'forensic_limitation'),('unrecognized',{},'unknown')])
def test_failure_attribution(reason,details,category):
    assert resources.attribution(reason,details)['category']==category
