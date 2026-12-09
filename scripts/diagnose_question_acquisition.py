"""6.203 synthetic question-driven acquisition; scripted inference, no private data."""
import argparse,hashlib,json,os,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

def fixture(root):
    from scripts.diagnose_conversational_continuity import fixture as base
    from forensic_assistant.database.db import connect
    from forensic_assistant.database.artifacts import register,add_object,add_timestamp
    path,sid,ids=base(root);db=connect(path);files=[]
    for i in range(7):
        eid='MFT:'+'c'*64+':'+str(10+i);files.append(eid)
        target=r'C:\Lab\harbor.ps1' if i==0 else r'C:\Archive'+str(i)+r'\harbor.ps1'
        register(db,dict(evidence_id=eid,source_type='mft',artifact_type='mft_record',file_sha256='c'*64,source_file='MFT',locator_json='{}',original_json='{}'))
        db.execute('INSERT INTO mft_records VALUES (?,10,1,1,0,100,NULL,NULL,1024,?,?)',(eid,'{}',b''))
        db.execute('INSERT INTO mft_names VALUES (?,?,?,?,?,?,?,?)',(eid,'FN:0','harbor.ps1',1,5,1,target,'complete'))
        add_object(db,eid,'path','file_path',target)
        for slot,stamp,label in [('SI:created','11:00:00','MFT SI Created'),('FN:created','11:00:05','MFT FN Created')]:
            add_timestamp(db,eid,dict(slot=slot,timestamp_utc='2024-06-01T'+stamp+'Z',meaning=label,source='Synthetic',normalization_status='normalized'))
    pf=ids['prefetch']
    for i,value in enumerate([r'C:\Windows\ordinary.dll',r'C:\Lab\harbor.ps1']):
        db.execute('INSERT INTO prefetch_references VALUES (?,?,?)',(pf,i,value));add_object(db,pf,'ref:'+str(i),'referenced_file',value)
    browser=db.execute("SELECT evidence_id,original_json FROM evidence_records WHERE source_type='browser'").fetchone()
    raw=json.loads(browser[1]);raw['target_path']=r'C:\Lab\harbor.ps1'
    db.execute('UPDATE evidence_records SET original_json=? WHERE evidence_id=?',(json.dumps(raw),browser[0]));add_object(db,browser[0],'script','download_target',r'C:\Lab\harbor.ps1')
    db.commit();assert not db.execute('PRAGMA foreign_key_check').fetchone();db.close()
    return path,sid,{**ids,'files':files,'browser':browser[0]}

def run(root):
    from scripts.diagnose_collaborative import response
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    from forensic_assistant.conversational_ai.assistant import Assistant,render
    from forensic_assistant.conversational_ai.workspace import events,reconstruct
    root=Path(root);path,sid,ids=fixture(root);before=hashlib.sha256(path.read_bytes()).hexdigest();turns=[]
    def respond(messages):
        if 'assistant-intent-v2' in messages[0]['content']:return response(json.dumps(dict(contract='assistant-intent-v2',intent='unsupported_files' if json.loads(messages[1]['content'])['question']=='Which process created this file?' else 'exploratory',candidate_ids=[],evidence_ref=None,clarification=None)))
        return response(json.dumps(dict(contract='assistant-explanation-v1',answer='The recorded block is an intervention, not successful script execution.',status='partially_answered',context_question=None)))
    s=Session(authorize(path,[sid],'2024-06-01T00:00:00Z','2024-06-02T00:00:00Z',FAMILIES,'openai','scripted'),ScriptedProvider([respond]*20),lambda _:True);a=Assistant(s)
    def ask(q):
        n=s.used['requests'];v=a.ask(q);turns.append((q,v,s.used['requests']-n));return v
    try:
        ask('What suspicious activity occurred?')
        event=ask('Explain the earlier PowerShell block.');assert event['observations'][0]['evidence_id']==ids['block']
        answer=ask('Does the forensic evidence establish whether the script existed on the machine, and when it was created?')
        assert answer['service']=='file_evidence' and [p['evidence_id'] for p in answer['observations']]==ids['files'][:1],answer
        assert answer['historical_observations'][0]['evidence_id']==ids['block']
        assert {__import__('decimal').Decimal(d['seconds']) for d in answer['derived']}=={19,24},answer['derived']
        assert 'MFT SI Created' in render(answer) and 'MFT FN Created' in render(answer)
        ask('Find all recorded executions of powershell.exe.');assert turns[-1][2]==0
        found=ask('Find all filesystem records for harbor.ps1.');assert turns[-1][2]==0
        seen=[p['evidence_id'] for p in found['observations']];assert all(p['artifact']=='mft' for p in found['observations'])
        while found['more_available']:
            found=ask('/more');seen.extend(p['evidence_id'] for p in found['observations'])
        assert len(seen)==len(set(seen))==7 and set(seen)==set(ids['files']),seen
        generic=ask('Search for harbor.ps1');assert turns[-1][2]==0
        all_pages=list(generic['observations'])
        while generic['more_available']:
            generic=ask('/more');all_pages.extend(generic['observations'])
        pf=next(p for p in all_pages if p['evidence_id']==ids['prefetch'])
        assert any(f['value']==r'C:\Lab\harbor.ps1' for f in pf['fields']) and any(b['role']=='referenced_file' for b in pf['match_basis'])
        assert ids['browser'] in {p['evidence_id'] for p in all_pages}
        exact=ask(r'Show filesystem metadata for C:\Lab\harbor.ps1');assert [p['evidence_id'] for p in exact['observations']]==ids['files'][:1]
        ask(r'Show filesystem metadata for C:\Lab\harbor.ps1');assert s.used['retained_results_reused']>0
        unsupported=ask('Which process created this file?');assert unsupported['status']=='unsupported_capability'
        from forensic_assistant.conversational_ai.assistant_io import operation
        rejected=operation(s,'search_evidence',dict(artifact='evtx',object_basename='harbor.ps1',limit=3))
        assert rejected['operation_failed'] and not rejected['records']
        ask('Summarize our findings')
    finally:s.close()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==before and s.worker.process.poll() is not None
    assert reconstruct(s.journal.path,root/'replay-a')==reconstruct(s.journal.path,root/'replay-b')
    es=list(events(s.journal.path))
    report=dict(version=__import__('forensic_assistant').__version__,checks=dict(evidence_unchanged=True,replay_equal=True,worker_closed=True,automatic_filesystem=True,distinct_timestamp_meanings=True,listing_complete=True,matching_prefetch_reference=True,rejection_not_negative=True),
        turns=[e['data'] for e in es if e['kind']=='assistant_turn_metrics'],
        operations=[dict(name=e['data']['name'],artifact=e['data']['arguments'].get('artifact'),argument_names=sorted(e['data']['arguments']),seconds=e['data'].get('duration_seconds')) for e in es if e['kind']=='tool_result'],
        failures=[{k:e['data'].get(k) for k in ('tool','code')} for e in es if e['kind']=='tool_failure'],cache_hits=sum(e['kind']=='assistant_search_reuse' for e in es),
        limitation='Scripted provider verifies plumbing, not live model reasoning.')
    report['path_correspondence_checks']=run_relative_paths(root/'relative-paths')
    from scripts.diagnose_temporal_objectives import run as temporal_run
    report['temporal_checks']=temporal_run(root/'temporal')
    report['temporal_metrics']=json.loads((root/'temporal'/'metrics.json').read_text(encoding='utf-8'))
    from scripts.diagnose_temporal_retrieval import run as retrieval_run
    report['temporal_retrieval_checks']=retrieval_run(root/'temporal-retrieval')
    from scripts.diagnose_historical_entities import run as entity_run
    report['historical_entity_checks']=entity_run(root/'historical-entities')
    (root/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    (root/'synthetic-conversation.txt').write_text('\n\n'.join(q+'\n'+render(v) for q,v,_ in turns),encoding='utf-8')
    return report

def run_relative_paths(root):
    """Independent acquired-volume fixture; originals changed only before authorization."""
    from forensic_assistant.database.db import connect
    from forensic_assistant.database.artifacts import add_object
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    from forensic_assistant.conversational_ai.assistant import Assistant,render
    from forensic_assistant.conversational_ai.workspace import events,reconstruct
    path,sid,ids=fixture(root);db=connect(path)
    for i,eid in enumerate(ids['files']):
        target=r'\Lab\harbor.ps1' if i==0 else r'\Archive'+str(i)+r'\harbor.ps1'
        db.execute('DELETE FROM evidence_objects WHERE evidence_id=?',(eid,))
        db.execute('UPDATE mft_names SET reconstructed_path=? WHERE evidence_id=?',(target,eid))
        add_object(db,eid,'path','file_path',target)
    add_object(db,ids['files'][0],'dos','file_path',r'\LAB~1\harbor.ps1')
    # No inferred logical-drive binding from the acquisition environment.
    db.execute('UPDATE source_assertions SET volume_root=NULL')
    from forensic_assistant.database.db import register_source
    from forensic_assistant.database import sources
    from forensic_assistant.database.artifacts import register,add_timestamp
    second=sources.create(db,hostname='other-training-volume',volume_root='D:')
    digest='e'*64;register_source(db,digest,100,'other-MFT');sources.assign(db,second,[digest],reason='Synthetic second volume')
    peer='MFT:'+digest+':10';ids['files'].append(peer)
    register(db,dict(evidence_id=peer,source_type='mft',artifact_type='mft_record',file_sha256=digest,source_file='other-MFT',locator_json='{}',original_json='{}'))
    db.execute('INSERT INTO mft_records VALUES (?,10,1,1,0,100,NULL,NULL,1024,?,?)',(peer,'{}',b''))
    db.execute('INSERT INTO mft_names VALUES (?,?,?,?,?,?,?,?)',(peer,'FN:0','harbor.ps1',1,5,1,r'\Lab\harbor.ps1','complete'))
    add_object(db,peer,'path','file_path',r'\Lab\harbor.ps1')
    for slot,stamp,label in [('SI:created','11:00:00','MFT SI Created'),('FN:created','11:00:05','MFT FN Created')]:
        add_timestamp(db,peer,dict(slot=slot,timestamp_utc='2024-06-01T'+stamp+'Z',meaning=label,source='Synthetic',normalization_status='normalized'))
    db.commit();db.close();before=hashlib.sha256(path.read_bytes()).hexdigest()
    s=Session(authorize(path,[sid,second],'2024-06-01T00:00:00Z','2024-06-02T00:00:00Z',FAMILIES,'openai','scripted'),ScriptedProvider([]),lambda _:True);a=Assistant(s)
    try:
        a.ask('Find evtx records for harbor.ps1')
        a.ask('Select',reference=s.workspace.display_reference(ids['block']))
        answer=a.ask('When was the script created?')
        assert {p['evidence_id'] for p in answer['observations']}=={ids['files'][0],peer},answer
        assert [v['method'] for v in answer['retrieval_stages']]==['normalized_path','volume_relative']
        assert any(v['recorded_volume_root']=='D:' for v in answer['path_correspondence'])
        assert len({tuple(v['source_ids']) for v in answer['path_correspondence']})==2
        assert answer['historical_observations'][0]['evidence_id']==ids['block']
        assert {__import__('decimal').Decimal(v['seconds']) for v in answer['derived']}=={19,24}
        assert any(p['category']=='matching_hierarchy_volume_unverified' for p in answer['path_correspondence'][0]['recorded_paths'])
        exact=a.ask(r'Show exact-only filesystem metadata for "C:\Lab\harbor.ps1"')
        assert not exact['observations'] and len(exact['retrieval_stages'])==1
        other=a.ask(r'Show filesystem metadata for C:\Missing\harbor.ps1')
        assert [v['method'] for v in other['retrieval_stages']]==['normalized_path','volume_relative','basename_candidate']
        seen=[]
        while True:
            seen.extend(v['evidence_id'] for v in other['observations'])
            assert all(not v['suitable_for_qualified_chronology'] for v in other['path_correspondence'])
            if not other['more_available']:break
            other=a.ask('/more')
        assert len(seen)==len(set(seen))==8 and set(seen)==set(ids['files'])
        assert s.used['requests']==0
        output=render(answer)
    finally:s.close()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==before and s.worker.process.poll() is not None
    assert reconstruct(s.journal.path,root/'replay-a')==reconstruct(s.journal.path,root/'replay-b')
    assert not any(e['kind']=='tool_failure' for e in events(s.journal.path))
    (root/'relative-path-conversation.txt').write_text(output,encoding='utf-8')
    return dict(qualified_relative_match=True,multiple_volumes_kept_distinct=True,exact_only_preserved=True,basename_continuation_complete=True,unknown_volume_qualified=True,chronology_qualified=True,zero_inference=True,evidence_unchanged=True,replay_equal=True,worker_closed=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args();os.environ['LOCALAPPDATA']=str(a.output.resolve());print(json.dumps(run(a.output),indent=2))
