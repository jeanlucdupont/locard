"""Retained synthetic long-history acceptance. Never opens real evidence or inference."""
import argparse,hashlib,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts.diagnose_investigative_memory import synthetic_case,reply,last

def run(root):
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.workspace import reconstruct
    from scripts.analyze_investigation_continuity import analyze
    root=Path(root);root.mkdir(parents=True,exist_ok=False)
    path,sid,before=synthetic_case(root);seen={}
    def inspect(messages):
        seen['eid']=last(messages)['records'][0]['evidence_id']
        return reply(name='show_evidence',args=dict(evidence_id=seen['eid'],limit=40))
    def verify(messages):
        fields=last(messages)['fields'];f=next(f for f in fields if f['field']=='/command_line');seen['value']=f['value']
        seen['other']=[next(f for f in fields if f['field']==pointer) for pointer in ('/event_id','/process_name')]
        return reply(name='verify_observation',args=dict(evidence_id=seen['eid'],field='/command_line',value_json=json.dumps(seen['value'])))
    def verify_other(messages):
        assert last(messages)['verified'];f=seen['other'].pop(0)
        return reply(name='verify_observation',args=dict(evidence_id=seen['eid'],field=f['field'],value_json=json.dumps(f['value'])))
    def again(messages):
        assert last(messages)['verified']
        return reply(name='verify_observation',args=dict(evidence_id=seen['eid'],field='/command_line',value_json=json.dumps(seen['value'])))
    query=dict(artifact='evtx',process='absent-synthetic.exe',limit=2)
    steps=[reply(name='search_evidence',args=dict(artifact='evtx',limit=1)),inspect,verify,verify_other,verify_other,again,
        reply(name='note',args=dict(kind='hypothesis',text='Document review may reflect ordinary authorized work; alternative unauthorized use is unresolved.',status='active',alternatives=['Unauthorized use remains possible.'])),
        reply(name='note',args=dict(kind='open_question',text='Determine whether document review was authorized.',status='unresolved')),
        reply(name='search_evidence',args=query),reply(name='search_evidence',args=dict(artifact='evtx',process='other-absent.exe',limit=1))]
    steps.extend(reply(name='note',args=dict(kind='open_question',text='Unrelated synthetic coverage question '+str(i),status='unresolved')) for i in range(8))
    steps.extend([reply(name='search_evidence',args=query),reply('Partial assessment; intent remains unresolved.')])
    provider=ScriptedProvider(steps)
    # Keep the previous release's 256 KiB envelope to isolate memory from the
    # separately tested larger cloud default; the long history still cannot fit.
    scope=authorize(path,[sid],'2020-01-01T00:00:00Z','2020-01-02T00:00:00Z',FAMILIES,'openai','gpt-6.2-sol',{'request_bytes':262144})
    provider.model_name='gpt-6.2-sol';session=Session(scope,provider,lambda _:True)
    try:
        answer=session.submit('Investigate document review without assuming compromise.')
        # Fully journaled later analyst exchanges, well beyond any first/last-N memory window.
        for i in range(80):
            content='Synthetic unrelated historical turn '+str(i)+' '+('context '*600)
            session.event('analyst_message',dict(text=content));session.turns.append([dict(role='user',content=content)])
        session._objective_text='Investigate document review without assuming compromise.'
        messages,omitted=session.messages()
        state=json.loads(next(m['content'].split(': ',1)[1] for m in messages if m['role']=='user' and m['content'].startswith('LOCAL NOTEBOOK CONTEXT')))
        checks=dict(exact_verified_value=any(i['value']==seen['value'] for i in state['verified']['items']),
            deduplicated=state['verified']['total']==3,all_verified_projected=len(state['verified']['items'])==3,
            unresolved_retained=any(i['kind']=='open_question' for i in state['active_notes']['items']),
            hypothesis_retained=any(i['kind']=='hypothesis' for i in state['active_notes']['items']),
            negative_coverage_retained=sum(i.get('matches_returned')==0 and bool(i.get('coverage')) for i in state['completed_actions']['items'])>=2,
            consolidation=omitted>0,reuse=session.used['retained_results_reused']==1,
            fresh_verifications=session.workspace.db.execute('SELECT count(*) FROM verifications').fetchone()[0]==4,
            partial_assessment=bool(answer['interpretation']))
        session.event('provider_attempt',dict(messages=messages,tools=session.catalog(),usage=session.usage(),history_blocks_omitted=omitted))
        # Scripted response only; explicitly no network or paid inference.
        session.event('provider_response',reply('Synthetic continuation acknowledgement.'))
    finally:session.close()
    checks['evidence_unchanged']=hashlib.sha256(path.read_bytes()).hexdigest()==before
    checks['worker_closed']=session.worker.process.poll() is not None
    a=reconstruct(session.journal.path,root/'replay-a');b=reconstruct(session.journal.path,root/'replay-b')
    checks['deterministic_replay']=a==b
    result=dict(checks=checks,journal=str(session.journal.path),workspace_bytes=(session.journal.path/'workspace.db').stat().st_size,
        journal_bytes=(session.journal.path/'events.jsonl').stat().st_size,projected_state_bytes=len(json.dumps(state).encode()),
        usage=session.usage(),continuity=analyze(session.journal.path),provider_requests=0,
        limitation='Scripted synthetic engineering test, not a model-quality evaluation.')
    (root/'diagnostic.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    assert all(checks.values()),checks
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output-dir',type=Path,required=True)
    args=p.parse_args();print(json.dumps(run(args.output_dir),indent=2))
