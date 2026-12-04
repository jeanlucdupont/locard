"""Bounded offline synthetic admission diagnostic. No evidence or provider access."""
import json,sys,tempfile
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from forensic_assistant.conversational_ai.resources import capabilities,cloud_measure,attribution
from forensic_assistant.conversational_ai.cloud_context import build
from forensic_assistant.conversational_ai.contracts import DEFAULTS,authorize
from forensic_assistant.conversational_ai.service import Session,Paused
from scripts.investigation_baseline_metrics import summarize_events


def run():
    model='gpt-6.2-sol';results={}
    for name,size,ceiling in [('small',100,262144),('large_within_documented_capacity',180000,262144),('independent_byte_ceiling',180000,120000)]:
        results[name]=cloud_measure(model,{**DEFAULTS,'request_bytes':ceiling},[dict(role='user',content='synthetic '* (size//10))],[])
    first=[dict(role='user',content='Synthetic objective; original observations are not causal proof.')]
    call=dict(id='synthetic',type='function',function=dict(name='show_evidence',arguments='{"evidence_id":"synthetic-eid"}'))
    block=[dict(role='assistant',content='',tool_calls=[call]),dict(role='tool',tool_call_id='synthetic',content=json.dumps(dict(evidence_id='synthetic-eid',fields=[dict(field='/value',value='x'*30000,truncated=False)])))]
    limits={**DEFAULTS,'request_bytes':8000}
    for name,prefix,blocks in [('oversized_latest',[],[block]),('mandatory_envelope',[dict(role='system',content='x'*12000)],[block]),('consolidation',[],[[dict(role='assistant',content='x'*20000)],block])]:
        _,_,results[name]=build(model,limits,prefix,first,blocks,[])
    # Exercise actual admission with a disposable synthetic authorization. No
    # Session initialization/read view, worker, database, or provider is opened.
    with tempfile.TemporaryDirectory(prefix='locard-resource-synthetic-') as root:
        path=Path(root)/'synthetic';path.write_bytes(b'not evidence')
        scope=authorize(path,['synthetic'],'2026-01-01T00:00:00Z','2026-01-02T00:00:00Z',['mft'],'openai',model,{'requests':1})
        session=Session.__new__(Session);session._scope=json.dumps(scope)
        session.provider=SimpleNamespace(provider_name='openai',model_name=model)
        session.closed=session.cancelled=False;session.started=None
        session.used=dict(requests=1,active_seconds=0,tokens=0,unknown_usage=0)
        session.journal=SimpleNamespace(size=0,count=0)
        try:session.admit('requests')
        except Paused as exc:results['explicit_budget']=dict(reason=str(exc),attribution=attribution(str(exc)))
    results['close_after_pause']=summarize_events([
        dict(sequence=0,kind='analyst_message',data={}),
        dict(kind='paused',data=dict(reason='CONTEXT_CAPACITY',attribution=attribution('CONTEXT_CAPACITY'))),
        dict(kind='terminal',data=dict(termination='COMPLETED',cleanup_confirmed=True,read_view_confirmed=True,usage={}))])['investigation_outcome']
    results['recoverable_failure_policy']=dict(reason='REPEATED_TOOL_FAILURE',**attribution('REPEATED_TOOL_FAILURE'),
        regression='tests/test_investigative_progress.py and tests/test_conversation_resources.py execute scripted recovery and containment; acceptance block runs them.')
    assert results['small']['fits'] and results['large_within_documented_capacity']['fits']
    assert results['independent_byte_ceiling']['reason']=='request_bytes'
    assert results['oversized_latest']['fits'] and results['oversized_latest']['result_reductions']
    assert results['mandatory_envelope']['blocking_component']=='mandatory_envelope'
    assert results['consolidation']['history_omitted']==1
    assert results['explicit_budget']['reason']=='RESOURCE_LIMIT'
    assert results['close_after_pause']['known_incomplete']
    return dict(model_capabilities=capabilities(model),scenarios=results,provider_requests=0,case_access=False,
        limitation='Offline engineering acceptance only; no model reasoning-quality judgment. Synthetic protocol, not captured Case 14 evidence.')

if __name__=='__main__':print(json.dumps(capabilities('gpt-6.2-sol') if '--capacity' in sys.argv[1:] else run(),indent=2))
