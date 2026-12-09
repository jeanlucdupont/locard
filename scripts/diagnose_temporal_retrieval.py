"""Generic crowded temporal fixture, scripted provider only."""
import hashlib
import json
from pathlib import Path


def run(root):
    from scripts.diagnose_question_acquisition import fixture
    from scripts.diagnose_collaborative import response
    from forensic_assistant.database.db import connect
    from forensic_assistant.database.artifacts import register,add_timestamp
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    from forensic_assistant.conversational_ai.assistant import Assistant,render
    from forensic_assistant.conversational_ai.workspace import events,reconstruct
    root=Path(root);path,sid,ids=fixture(root);db=connect(path)
    anchor=ids['files'][0]
    db.execute("UPDATE evidence_timestamps SET timestamp_utc='2024-06-01T11:00:00Z' WHERE evidence_id=?",(anchor,))
    occurrence=db.execute('SELECT context_id,run_id FROM browser_record_occurrences WHERE evidence_id=?',(ids['browser'],)).fetchone()
    downloads=[];visits=[]
    for i in range(18):
        download=i>=10;eid='BROWSER:'+'b'*64+':crowded:'+str(i)
        stamp='2024-06-01T'+('10:59:'+str(30+i).zfill(2) if download else '10:55:'+str(i).zfill(2))+'Z'
        raw=dict(url='https://training.example/resources',title='Downloads page, not a download')
        if download:raw=dict(target_path='C:\\Lab\\package'+str(i)+'.zip',url='https://training.example/package'+str(i)+'.zip',referrer='https://training.example/resources',state=0,danger_type=0,total_bytes=1200)
        register(db,dict(evidence_id=eid,source_type='browser',artifact_type='browser_download' if download else 'browser_visit',file_sha256='b'*64,source_file='History',locator_json='{}',original_json=json.dumps(raw)))
        add_timestamp(db,eid,dict(slot='download:start' if download else 'visit',timestamp_utc=stamp,meaning='Browser download start' if download else 'Browser recorded visit',source='Synthetic',normalization_status='normalized'))
        db.execute('INSERT INTO browser_record_occurrences VALUES (?,?,?)',(eid,*occurrence))
        (downloads if download else visits).append(eid)
    for item,stamp in [(ids['attempt'],'10:59:52'),(ids['maintenance'],'10:58:00')]:
        db.execute('UPDATE events SET timestamp_utc=? WHERE id=?',('2024-06-01T'+stamp+'Z',item))
        db.execute('UPDATE evidence_timestamps SET timestamp_utc=? WHERE evidence_id=?',('2024-06-01T'+stamp+'Z',item))
    from forensic_assistant.database.db import register_source
    from forensic_assistant.database import sources
    sha='e'*64;register_source(db,sha,100,'SyntheticHive');sources.assign(db,sid,[sha],reason='Synthetic')
    db.execute('INSERT INTO registry_hives VALUES (?,?,?,0,?)',(sha,'SOFTWARE','synthetic','[]'))
    reg='REGISTRY:'+sha+':KeyOffset:1'
    register(db,dict(evidence_id=reg,source_type='registry',artifact_type='registry_key',file_sha256=sha,source_file='SyntheticHive',locator_json='{}',original_json='{}'))
    db.execute('INSERT INTO registry_keys VALUES (?,?,NULL,?)',(reg,r'Software\ExampleSuite\Recent',1))
    add_timestamp(db,reg,dict(slot='last_write',timestamp_utc='2024-06-01T10:59:55Z',meaning='Registry key last write',source='Synthetic',normalization_status='normalized'))
    db.commit();assert not db.execute('PRAGMA foreign_key_check').fetchone();db.close()
    before=hashlib.sha256(path.read_bytes()).hexdigest();turns=[]
    def reply(messages):
        if 'assistant-intent-v2' not in messages[0]['content']:
            return response(json.dumps(dict(contract='assistant-explanation-v1',answer='Recorded downloads and process observations precede creation. Their relationship remains unverified.',status='partially_answered',context_question=None)))
        q=json.loads(messages[1]['content'])['question'].lower()
        focused='downloaded' in q
        return response(json.dumps(dict(contract='assistant-intent-v4',intent='activity_after' if 'after' in q else 'activity_before',candidate_ids=[],evidence_ref=None,clarification=None,temporal=dict(anchor_meaning='creation',window_seconds=5400 if '1.5' in q else 9000 if 'thirty' in q else 300 if focused else None,duration_requested=focused,interpret=not focused,families=['browser'] if focused else [],objective='browser_downloads' if focused else 'possible_origin'))))
    s=Session(authorize(path,[sid],'2024-06-01T00:00:00Z','2024-06-02T00:00:00Z',FAMILIES,'openai','scripted'),ScriptedProvider([reply]*24),lambda _:True);a=Assistant(s)
    try:
        a.ask('Find evtx records for harbor.ps1');a.ask('Select',reference=s.workspace.display_reference(ids['block']));a.ask('When was the script created?')
        general=a.ask('What happened before creation and might explain its origin?');turns.append(general)
        assert ids['attempt'] in {p['evidence_id'] for p in general['observations']}
        assert set(downloads)&{p['evidence_id'] for p in general['observations']}
        assert len([p for p in general['observations'] if p['evidence_id'] in visits])<=1
        n=s.used['requests'];focused=a.ask('Were any files downloaded during the five minutes before the script was created?');turns.append(focused)
        assert s.used['requests']-n==1,focused  # classification, no formatting inference
        assert focused['interval']['window_seconds']==300
        assert all(p['artifact']=='browser' for p in focused['observations'])
        assert all(c['arguments']['artifact']=='browser' and c['arguments']['browser_kind']=='download' and c['arguments']['temporal_order']=='desc' for c in focused['coverage'])
        assert focused['objective_search_status']=='matching_records_found'
        assert downloads[-1] in {p['evidence_id'] for p in focused['observations']}
        assert any(f['field'].endswith('target_path') for p in focused['observations'] for f in p['fields'])
        seen={p['evidence_id'] for p in focused['observations']}
        while focused['more_available']:
            index=a.context()['suggestions'].index('matching_records')+1
            focused=a.ask('Continue',selection=index)
            seen.update(p['evidence_id'] for p in focused['observations'])
        assert set(downloads)<=seen and not set(visits)&seen
        numeric=a.ask('Were any files downloaded during the 5 minutes before the script was created?')
        assert numeric['interval']==turns[1]['interval']
        decimal=a.ask('Were any files downloaded during the 1.5 hours before creation?');assert decimal['interval']['window_seconds']==5400
        compound=a.ask('Were any files downloaded during the two hours and thirty minutes before creation?');assert compound['interval']['window_seconds']==9000
        empty=a.ask('Were any files downloaded during the five minutes after creation?');assert empty['objective_search_status']=='completed_no_matches',empty
        assert ids['block'] in {p['evidence_id'] for p in numeric['historical_observations']}
        a.ask('Summarize our findings')
    finally:s.close()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==before
    assert s.worker.process.poll() is not None
    assert reconstruct(s.journal.path,root/'replay-a')==reconstruct(s.journal.path,root/'replay-b')
    es=list(events(s.journal.path));assert not any(e['kind']=='tool_failure' for e in es)
    (root/'conversation.txt').write_text('\n\n'.join(render(v) for v in turns),encoding='utf-8')
    (root/'metrics.json').write_text(json.dumps(dict(turns=[e['data'] for e in es if e['kind']=='assistant_turn_metrics'],operation_timings=[dict(name=e['data']['name'],seconds=e['data'].get('duration_seconds')) for e in es if e['kind']=='tool_result']),indent=2),encoding='utf-8')
    return dict(focused_downloads=True,semantic_duration=True,numeric_equivalent=True,decimal_correct=True,compound_correct=True,nearest_downloads=True,visits_not_downloads=True,redundancy_deferred=True,continuation_complete=True,negative_search_qualified=True,historical_preserved=True,evidence_unchanged=True,replay_equal=True,worker_closed=True)
