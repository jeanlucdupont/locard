"""Retained 6.202 synthetic continuity diagnostic. Scripted inference only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))


def fixture(root):
    from scripts.diagnose_collaborative import fixture as base
    from forensic_assistant.database.db import connect,insert_events,register_source
    from forensic_assistant.database import sources
    from forensic_assistant.database.artifacts import register,add_object,add_timestamp
    from forensic_assistant.ingest.normalize import normalize,SECURITY
    from xml.sax.saxutils import escape
    path,sid,old=base(root);db=connect(path);ids={'unrelated':old[4]}
    rows=[('attempt',SECURITY,'Security',4688,{'NewProcessName':'powershell.exe','CommandLine':'powershell.exe -EncodedCommand QQ== -WindowStyle Hidden','ParentProcessName':'wmiprvse.exe'}),
          ('maintenance',SECURITY,'Security',4688,{'NewProcessName':'powershell.exe','CommandLine':'powershell.exe Get-Service'}),
          ('maintenance2',SECURITY,'Security',4688,{'NewProcessName':'powershell.exe','CommandLine':'powershell.exe -NoProfile Get-Date'}),
          ('script','Microsoft-Windows-PowerShell','Microsoft-Windows-PowerShell/Operational',4104,{'ScriptBlockText':'Get-Content C:\\Lab\\harbor.txt','Path':'C:\\Lab\\harbor.ps1'}),
          ('block','Microsoft-Windows-Windows Defender','Microsoft-Windows-Windows Defender/Operational',1121,{'Process Name':'wmiprvse.exe','Path':'C:\\Lab\\harbor.ps1','Target Commandline':'powershell.exe -File C:\\Lab\\harbor.ps1','ID':'synthetic-rule-12','Rule Name':'Synthetic child-process control','Action Name':'Block','Detection User':'LAB\\Analyst','Parent Commandline':'wmiprvse.exe -Embedding'})]
    for n,(name,provider,channel,event,data) in enumerate(rows,20):
        fields=''.join('<Data Name="'+k+'">'+escape(v)+'</Data>' for k,v in data.items())
        xml=f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{provider}"/><EventID>{event}</EventID><Channel>{channel}</Channel><TimeCreated SystemTime="2024-06-01T11:00:{n}Z"/></System><EventData>{fields}</EventData></Event>'
        row=normalize(xml,'a'*64,'training.evtx',n);insert_events(db,[row]);ids[name]=row.id
    sha='d'*64;register_source(db,sha,100,'training.pf');sources.assign(db,sid,[sha],reason='Synthetic')
    eid='PREFETCH:'+sha+':1';register(db,dict(evidence_id=eid,source_type='prefetch',artifact_type='prefetch',file_sha256=sha,source_file='training.pf',locator_json='{}',original_json='{}'))
    db.execute('INSERT INTO prefetch_records VALUES (?,?,?,?,?,?,?)',(eid,'powershell.exe',1,2,30,b'synthetic','{}'))
    add_object(db,eid,'path','executable_name','powershell.exe')
    for i in range(2):add_timestamp(db,eid,dict(slot='run:'+str(i),timestamp_utc=f'2024-06-01T11:01:0{i}Z',source='Synthetic',meaning='Prefetch recorded execution time',normalization_status='normalized'))
    ids['prefetch']=eid;db.commit();assert not db.execute('PRAGMA foreign_key_check').fetchone();db.close()
    return path,sid,ids


def run(root):
    from scripts.diagnose_collaborative import response
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    from forensic_assistant.conversational_ai.assistant import Assistant,render
    from forensic_assistant.conversational_ai.assistant_collaboration import PREFIX,unpack
    from forensic_assistant.conversational_ai.workspace import events,reconstruct
    root=Path(root);path,sid,ids=fixture(root);before=hashlib.sha256(path.read_bytes()).hexdigest();captures=[];turns=[]
    def respond(messages):
        data=json.loads(messages[1]['content']);q=data['question']
        if 'assistant-intent-v2' in messages[0]['content']:
            kind='analyst_context' if q.startswith('This maintenance') else 'interpret_evidence' if q.startswith('Does this context') else 'exploratory'
            return response(json.dumps(dict(contract='assistant-intent-v2',intent=kind,candidate_ids=[],evidence_ref=None,clarification=None)))
        packet=unpack(json.loads(next(m['content'][len(PREFIX):] for m in messages if m['content'].startswith(PREFIX))))
        captures.append((q,packet,data))
        if q.startswith('Were there'):
            assert ids['block'] in [p['evidence_id'] for p in packet['original_pages']]
            assert data['search_summary']['availability']['evtx']=='available'
        if q.startswith('Does this context'):assert data['analyst_context']['items']
        return response(json.dumps(dict(contract='assistant-explanation-v1',answer='The recorded block '+ids['block']+' is an intervention, not proof of completed script effects. Original /timestamp_utc preserves event time.',status='partially_answered',context_question=None)))
    s=Session(authorize(path,[sid],'2024-06-01T00:00:00Z','2024-06-02T00:00:00Z',FAMILIES,'openai','scripted'),ScriptedProvider([respond]*24),lambda _:True);a=Assistant(s)
    def ask(q,**kw):
        n=s.used['requests'];answer=a.ask(q,**kw);turns.append((q,answer,s.used['requests']-n));return answer
    try:
        first=ask('What suspicious activity occurred?');assert ids['block'] in [p['evidence_id'] for p in first['observations']]
        brief=next(p for p in first['observations'] if p['evidence_id']==ids['block'])
        focused=ask('Were there any suspicious PowerShell executions?');assert turns[-1][2]==1 and focused['historical_included']>0
        ask('Find all recorded executions of powershell.exe.');assert turns[-1][2]==0
        details=ask('Earlier you identified a PowerShell execution attempt blocked by Defender. Tell me more about that event.')
        assert details['service']=='interpret_evidence' and turns[-1][2]==1
        page=details['observations'][0];assert page['evidence_id']==ids['block'] and len(page['fields'])>len(brief['fields'])
        assert all(v in json.dumps(page) for v in ('synthetic-rule-12','Detection User','harbor.ps1'))
        ask('What was the command in that PowerShell Defender alert?');assert turns[-1][2]==0
        ambiguous=ask('Tell me more about the blocked execution you found earlier.')
        assert ambiguous['status']=='ambiguous' and len(ambiguous['history_choices'])==2 and turns[-1][2]==0
        # Choices use the ordinary numbered-action mechanism, no classifier request.
        choice=next(i for i,v in enumerate(ambiguous['suggestions'],1) if v['evidence_id']==ids['block'])
        ask(str(choice),selection=choice);assert turns[-1][2]==1
        ask('This maintenance was not scheduled.');assert turns[-1][1]['service']=='analyst_context'
        ask('Does this context change your interpretation?')
        summary=ask('Summarize our findings');plain=render(summary)
        assert ids['block'] not in plain and 'Incident (investigator assertion)' not in plain
        assert '/timestamp_utc' not in plain and ids['block'] in render(summary,technical=True)
    finally:s.close()
    one=reconstruct(s.journal.path,root/'replay-one');two=reconstruct(s.journal.path,root/'replay-two')
    assert one==two and before==hashlib.sha256(path.read_bytes()).hexdigest() and s.worker.process.poll() is not None
    es=list(events(s.journal.path))
    report=dict(version=__import__('forensic_assistant').__version__,checks=dict(replay_equal=True,evidence_unchanged=True,worker_closed=True,historical_originals_included=True,automatic_deepening=True,ambiguity_preserved=True),
        turns=[e['data'] for e in es if e['kind']=='assistant_turn_metrics'],
        history=[{k:e['data'].get(k) for k in ('outcome','more','prior_disclosure')} for e in es if e['kind']=='assistant_history_resolution'],
        memory=[e['data'] for e in es if e['kind']=='assistant_memory_selection'],
        operations=[dict(service=e['data']['name'],seconds=e['data'].get('duration_seconds'),fields=len(e['data']['result'].get('fields',[])),omitted=e['data']['result'].get('fields_omitted'),coverage={k:v for k,v in e['data']['result'].get('coverage',{}).items() if type(v) in (bool,int,float)}) for e in es if e['kind']=='tool_result'],
        caches=[{k:e['data'].get(k) for k in ('cache_hit','population_records','construction_seconds','filtering_seconds','rehydration_seconds','serialization_seconds','status')} for e in es if e['kind']=='preliminary_computation'],
        provider='Scripted; prose and token usage are synthetic, not measured reasoning quality')
    (root/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    (root/'synthetic-conversation.txt').write_text('\n\n'.join(q+'\n'+render(v) for q,v,_ in turns),encoding='utf-8')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);args=p.parse_args()
    os.environ['LOCALAPPDATA']=str(args.output.resolve())
    print(json.dumps(run(args.output),indent=2))
