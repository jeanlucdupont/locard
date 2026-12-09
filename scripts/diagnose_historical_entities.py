"""Retained generic original-entity diagnostic; no live provider or private data."""
import hashlib,json
from pathlib import Path


def run(root):
    from scripts.diagnose_question_acquisition import fixture
    from scripts.diagnose_collaborative import response
    from forensic_assistant.database.db import connect,insert_events
    from forensic_assistant.database.artifacts import register,add_object,add_timestamp
    from forensic_assistant.ingest.normalize import normalize,SECURITY
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    from forensic_assistant.conversational_ai.assistant import Assistant,render
    from forensic_assistant.conversational_ai.workspace import events,reconstruct
    root=Path(root);path,sid,ids=fixture(root);db=connect(path)
    name='Harbor Field Notes.v3.zip';archive='C:\\Downloads\\'+name
    db.execute("UPDATE evidence_timestamps SET timestamp_utc='2024-06-01T11:00:00Z' WHERE evidence_id=?",(ids['files'][0],))
    occurrence=db.execute('SELECT context_id,run_id FROM browser_record_occurrences WHERE evidence_id=?',(ids['browser'],)).fetchone()
    downloads=[]
    for n,target in enumerate([archive,r'C:\Downloads\Beacon Utility Setup.exe']):
        eid='BROWSER:'+'b'*64+':entity:'+str(n);downloads.append(eid)
        register(db,dict(evidence_id=eid,source_type='browser',artifact_type='browser_download',file_sha256='b'*64,source_file='History',locator_json='{}',original_json=json.dumps(dict(target_path=target,url='https://training.example/package'+str(n),state=1,total_bytes=1200))))
        add_object(db,eid,'target','download_target',target)
        add_timestamp(db,eid,dict(slot='start',timestamp_utc='2024-06-01T10:59:4'+str(n)+'Z',meaning='Browser download start',source='Synthetic',normalization_status='normalized'))
        db.execute('INSERT INTO browser_record_occurrences VALUES (?,?,?)',(eid,*occurrence))
    archive_files=[]
    for n in range(7):
        eid='MFT:'+'c'*64+':entity:'+str(n);archive_files.append(eid)
        target=archive if n==0 else 'C:\\Other'+str(n)+'\\'+name
        register(db,dict(evidence_id=eid,source_type='mft',artifact_type='mft_record',file_sha256='c'*64,source_file='MFT',locator_json='{}',original_json='{}'))
        db.execute('INSERT INTO mft_records VALUES (?,10,1,1,0,1200,NULL,NULL,1024,?,?)',(eid,'{}',b''))
        db.execute('INSERT INTO mft_names VALUES (?,?,?,?,?,?,?,?)',(eid,'FN:0',name,1,5,1,target,'complete'))
        add_object(db,eid,'path','file_path',target)
        add_timestamp(db,eid,dict(slot='created',timestamp_utc='2024-06-01T10:59:50Z',meaning='MFT SI Created',source='Synthetic',normalization_status='normalized'))
    db.execute('INSERT INTO prefetch_references VALUES (?,?,?)',(ids['prefetch'],2,archive));add_object(db,ids['prefetch'],'ref:2','referenced_file',archive)
    from xml.sax.saxutils import escape
    command='archive-tool.exe inspect "'+archive+'"'
    xml=f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{SECURITY}"/><EventID>4688</EventID><Channel>Security</Channel><TimeCreated SystemTime="2024-06-01T11:00:01Z"/></System><EventData><Data Name="NewProcessName">archive-tool.exe</Data><Data Name="CommandLine">{escape(command)}</Data></EventData></Event>'
    reference=normalize(xml,'a'*64,'training.evtx',70);insert_events(db,[reference])
    db.commit();assert not db.execute('PRAGMA foreign_key_check').fetchone();db.close()
    before=hashlib.sha256(path.read_bytes()).hexdigest();captured=[];answers=[]
    def reply(messages):
        data=json.loads(messages[1]['content']);q=data['question']
        if 'assistant-intent-v2' not in messages[0]['content']:
            captured.append(messages)
            return response(json.dumps(dict(contract='assistant-explanation-v1',answer='Original records contain archive references. Opening, extraction and a causal link to the script remain unproven.',status='partially_answered',context_question=None)))
        base=dict(contract='assistant-intent-v5',intent='file_interaction',candidate_ids=[],evidence_ref=None,clarification=None,temporal=None,historical_ids=[],evidence_refs=[],families=[])
        if 'downloaded before' in q:
            base.update(intent='activity_before',temporal=dict(anchor_meaning='creation',window_seconds=None,duration_requested=False,interpret=False,families=['browser'],objective='browser_downloads'))
        elif 'Relate' in q:
            byvalue=data['historical_entities']['items']
            base.update(intent='interpret_evidence',evidence_refs=[next(v['evidence_ref'] for v in byvalue if v['value']==archive and v['artifact']=='browser'),data['selected']])
        else:
            candidates=data['historical_entities']['items']
            assert any(v['value'].endswith('Setup.exe') for v in candidates)
            chosen=next(v for v in candidates if v['value']==archive and v['artifact']=='browser')
            assert chosen['evidence_ref']!=data['selected']
            base['historical_ids']=[chosen['id']]
        return response(json.dumps(base))
    s=Session(authorize(path,[sid],'2024-06-01T00:00:00Z','2024-06-02T00:00:00Z',FAMILIES,'openai','scripted'),ScriptedProvider([reply]*20),lambda _:True);a=Assistant(s)
    try:
        a.ask('Find evtx records for harbor.ps1');a.ask('Select',reference=s.workspace.display_reference(ids['block']));a.ask('When was the script created?')
        a.ask('Were any files downloaded before the script was created?')
        assert a.context()['selected']==ids['files'][0]
        n=s.used['requests'];v=a.ask('Is there any evidence that the downloaded ZIP file was opened or extracted, or that any files appeared as a result?');answers.append(v)
        assert s.used['requests']-n==2 and v['service']=='file_interaction',v
        assert v['resolved_subject']['value']==archive and v['resolved_subject']['evidence_id']==downloads[0]
        assert s.workspace.db.execute("SELECT 1 FROM field_exposures x JOIN events e ON x.event=e.sequence WHERE x.eid=? AND e.kind='provider_attempt'",(downloads[0],)).fetchone()
        assert v['coverage'] and all(i['value']==name for i in v['indicators'])
        assert 'unproven' in v['interpretation'] and any('extraction' in x for x in v['limitations'])
        equivalent=a.ask('Was the earlier downloaded archive used in the same sequence as the script?');answers.append(equivalent)
        assert equivalent['resolved_subject']['evidence_id']==downloads[0] and equivalent['service']=='file_interaction'
        assert a.context()['selected']==ids['files'][0]
        n=s.used['requests'];v=a.ask('Find all recorded references to "'+name+'".');answers.append(v)
        assert s.used['requests']==n and all(i['value']==name for i in v['indicators'])
        all_pages=list(v['observations'])
        while v['more_available']:
            v=a.ask('/more');all_pages.extend(v['observations'])
        found=[p['evidence_id'] for p in all_pages]
        assert len(found)==len(set(found))
        assert set(archive_files+[downloads[0],ids['prefetch'],reference.id])<=set(found)
        pf=next(p for p in all_pages if p['evidence_id']==ids['prefetch'])
        assert any(f['value']==archive for f in pf['fields'])
        assert any(b['role']=='referenced_file' and b['original_available'] for b in pf['match_basis'])
        a.ask('Select script',reference=s.workspace.display_reference(ids['files'][0]))
        both=a.ask('Relate the earlier archive download and the script creation without assuming causality.');answers.append(both)
        assert set(both['relationship_entities'])=={downloads[0],ids['files'][0]}
        wire=json.dumps(captured[-1]);assert downloads[0] in wire and ids['files'][0] in wire
        named=a.ask('Relate "'+name+'" and "harbor.ps1" without assuming causality.')
        assert set(named['relationship_entities'])=={downloads[0],ids['files'][0]}
        a.ask('Summarize our findings')
    finally:s.close()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==before and s.worker.process.poll() is not None
    assert reconstruct(s.journal.path,root/'replay-a')==reconstruct(s.journal.path,root/'replay-b')
    es=list(events(s.journal.path));assert not any(e['kind']=='tool_failure' for e in es)
    (root/'conversation.txt').write_text('\n\n'.join(render(v) for v in answers),encoding='utf-8')
    (root/'metrics.json').write_text(json.dumps(dict(turns=[e['data'] for e in es if e['kind']=='assistant_turn_metrics'],operations=[dict(name=e['data']['name'],seconds=e['data'].get('duration_seconds')) for e in es if e['kind']=='tool_result']),indent=2),encoding='utf-8')
    return dict(historical_archive_not_selected_script=True,semantic_routing=True,reference_acquisition=True,qualified_interaction=True,quoted_literal_exact=True,literal_zero_inference=True,matching_field_provenance=True,continuation_unique_complete=True,multiple_original_identities=True,evidence_unchanged=True,replay_equal=True,worker_closed=True)
