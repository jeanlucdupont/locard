"""Synthetic production temporal collaboration; never contacts a model."""
import json,hashlib
from pathlib import Path

def run(root):
    from scripts.diagnose_question_acquisition import fixture
    from scripts.diagnose_collaborative import response
    from forensic_assistant.database.db import connect
    from forensic_assistant.database.artifacts import add_object,add_timestamp
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    from forensic_assistant.conversational_ai.assistant import Assistant,render
    from forensic_assistant.conversational_ai.workspace import events,reconstruct
    root=Path(root);path,sid,ids=fixture(root);db=connect(path)
    # One relative script with equal creation clocks but different other clocks.
    eid=ids['files'][0]
    db.execute('DELETE FROM evidence_objects WHERE evidence_id=?',(eid,));add_object(db,eid,'path','file_path',r'\Lab\harbor.ps1')
    db.execute('UPDATE mft_names SET reconstructed_path=? WHERE evidence_id=?',(r'\Lab\harbor.ps1',eid))
    db.execute('UPDATE source_assertions SET volume_root=NULL')
    db.execute("UPDATE evidence_timestamps SET timestamp_utc='2024-06-01T11:00:00Z' WHERE evidence_id=?",(eid,))
    for slot,value,label in [('SI:modified','11:10:00','MFT SI Modified'),('SI:accessed','11:12:00','MFT SI Accessed')]:
        add_timestamp(db,eid,dict(slot=slot,timestamp_utc='2024-06-01T'+value+'Z',meaning=label,source='Synthetic',normalization_status='normalized'))
    db.execute("UPDATE evidence_timestamps SET timestamp_utc='2024-06-01T10:59:45Z' WHERE evidence_id=?",(ids['browser'],))
    # Move one genuine normalized process event into the preceding interval.
    db.execute("UPDATE events SET timestamp_utc='2024-06-01T10:59:50Z' WHERE id=?",(ids['attempt'],))
    db.execute("UPDATE evidence_timestamps SET timestamp_utc='2024-06-01T10:59:50Z' WHERE evidence_id=?",(ids['attempt'],))
    from forensic_assistant.database.artifacts import register
    nav='BROWSER:'+'b'*64+':navigation'
    register(db,dict(evidence_id=nav,source_type='browser',artifact_type='browser_visit',file_sha256='b'*64,source_file='History',locator_json='{}',original_json=json.dumps({'url':'https://training.example/docs/start','title':'Synthetic documentation visit'})))
    add_timestamp(db,nav,dict(slot='visit',timestamp_utc='2024-06-01T10:59:30Z',meaning='Browser recorded visit',source='Synthetic',normalization_status='normalized'))
    row=db.execute('SELECT context_id,run_id FROM browser_record_occurrences WHERE evidence_id=?',(ids['browser'],)).fetchone()
    db.execute('INSERT INTO browser_record_occurrences VALUES (?,?,?)',(nav,row[0],row[1]))
    db.execute("UPDATE evidence_timestamps SET timestamp_utc='2024-06-01T10:58:50Z' WHERE evidence_id=?",(ids['maintenance'],))
    db.execute("UPDATE events SET timestamp_utc='2024-06-01T10:58:50Z' WHERE id=?",(ids['maintenance'],))
    db.commit();db.close();before=hashlib.sha256(path.read_bytes()).hexdigest();captured=[]
    def respond(messages):
        data=json.loads(messages[1]['content']);question=data['question']
        if 'assistant-intent-v2' in messages[0]['content']:
            after='after' in question.lower()
            return response(json.dumps(dict(contract='assistant-intent-v3',intent='activity_after' if after else 'activity_before',candidate_ids=[],evidence_ref=None,clarification=None,temporal=dict(anchor_meaning='creation',window_seconds=None,interpret=True,families=[],objective='following_activity' if after else 'possible_origin'))))
        captured.append(messages)
        return response(json.dumps(dict(contract='assistant-explanation-v1',answer='The recorded download and process activity precede file creation. A possible delivery relationship remains an unproven hypothesis; proximity does not prove causation.',status='partially_answered',context_question=None)))
    s=Session(authorize(path,[sid],'2024-06-01T00:00:00Z','2024-06-02T00:00:00Z',FAMILIES,'openai','scripted'),ScriptedProvider([respond]*30),lambda _:True);a=Assistant(s)
    try:
        a.ask('Find evtx records for harbor.ps1');a.ask('Select',reference=s.workspace.display_reference(ids['block']))
        n=s.used['requests'];created=a.ask('When was the script created?')
        assert s.used['requests']==n and created['observations'][0]['evidence_id']==eid
        repeated=a.ask('When was this file created?')
        assert repeated['derived'] and all(len({v['evidence_id'] for v in d['supports']})>1 for d in repeated['derived'])
        q='What happened on the machine immediately before the script was created? Is there any evidence that could explain where it came from?'
        n=s.used['requests'];answer=a.ask(q)
        assert s.used['requests']-n==2 and answer['service']=='activity_before',answer
        assert answer['anchor']['timestamp'].startswith('2024-06-01T11:00:00')
        assert len(answer['anchor']['fields'])==2 and answer['temporal_diagnostics']['equivalent_values_consolidated']
        assert {ids['browser'],ids['attempt'],nav}<={p['evidence_id'] for p in answer['observations']},answer
        assert ids['block'] in {p['evidence_id'] for p in answer['historical_observations']}
        wire=json.dumps(captured[-1]);assert ids['browser'] in wire and ids['attempt'] in wire and nav in wire and 'causality' in wire
        assert all(len({v['evidence_id'] for v in d['supports']})>1 for d in created['derived'])
        choices=a.context()['suggestions'];index=choices.index('activity_before')+1;n=s.used['requests']
        numbered=a.ask('Selected action',selection=index);assert s.used['requests']==n and numbered['observations']
        wider=a.ask('What happened during the 15 minutes before this file was created?')
        assert wider['interval']['window_seconds']==900
        clipped=a.ask('What happened during the 24 hours before this file was created?')
        assert clipped['interval']['clipped'] and clipped['interval']['start']==s.scope['start']
        after=a.ask('What happened after the file was created?');assert after['interval']['direction']=='activity_after'
        # Retrieve a different original with disagreeing SI/FN creation clocks.
        a.ask(r'Show filesystem metadata for C:\Archive1\harbor.ps1')
        conflicting=a.ask('What happened before this file was created?');assert len(conflicting['anchor_choices'])==2
        assert all('E' in choice['label'] and 'Created' in choice['label'] for choice in conflicting['suggestions'])
        n=s.used['requests'];resolved=a.ask('Choose creation clock',selection=1)
        assert resolved['anchor'] and s.used['requests']-n==1  # interpretation only
        a.ask('Summarize our findings')
        output=render(answer)
        assert 'Subject:' in output and 'Requested window: 300 seconds before' in output
        assert answer['derived'] and all(v['supports'][0]['evidence_id']!=v['supports'][1]['evidence_id'] for v in answer['derived'])
    finally:s.close()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==before and s.worker.process.poll() is not None
    assert reconstruct(s.journal.path,root/'replay-a')==reconstruct(s.journal.path,root/'replay-b')
    es=list(events(s.journal.path));assert not any(e['kind']=='tool_failure' for e in es)
    diagnostics=dict(operation_timings=[dict(name=e['data']['name'],seconds=e['data'].get('duration_seconds'),event=e['sequence']) for e in es if e['kind']=='tool_result'],turns=[e['data'] for e in es if e['kind']=='assistant_turn_metrics'],provider_phases=[e['data'] for e in es if e['kind']=='assistant_provider_timing'],temporal_phases=[e['data'] for e in es if e['kind']=='assistant_temporal_timing'],original_cache_reuses=sum(e['kind']=='assistant_temporal_original_reuse' for e in es))
    (root/'metrics.json').write_text(json.dumps(diagnostics,indent=2),encoding='utf-8')
    (root/'temporal-conversation.txt').write_text(output,encoding='utf-8')
    return dict(zero_inference_creation=True,semantic_classification=True,equivalent_creation_anchor=True,preceding_originals_disclosed=True,numbered_action=True,disambiguation=True,explicit_duration=True,scope_clipped=True,no_self_comparison=True,qualified_origin=True,evidence_unchanged=True,replay_equal=True,worker_closed=True)
