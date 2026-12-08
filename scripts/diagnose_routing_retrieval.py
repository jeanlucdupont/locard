"""6.201 retained synthetic acceptance; no live providers or private cases."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))


def fixture(root):
    from scripts.diagnose_collaborative import fixture as base
    from forensic_assistant.database.db import connect,insert_events
    from forensic_assistant.database.artifacts import add_timestamp
    from forensic_assistant.ingest.normalize import normalize,SECURITY
    from xml.sax.saxutils import escape
    path,sid,ids=base(root);db=connect(path)
    specimens=[
        ('ordinary',SECURITY,'Security',4688,dict(NewProcessName=r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',CommandLine='powershell.exe Get-Date')),
        ('administrative',SECURITY,'Security',4688,dict(NewProcessName='powershell.exe',CommandLine='powershell.exe Get-Service')),
        ('suspicious',SECURITY,'Security',4688,dict(NewProcessName=r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',CommandLine='powershell.exe -EncodedCommand QQ== -WindowStyle Hidden',ParentProcessName='wscript.exe')),
        ('script','Microsoft-Windows-PowerShell','Microsoft-Windows-PowerShell/Operational',4104,dict(ScriptBlockText='Get-Content C:\\Lab\\training.txt',Path=r'C:\Lab\training.ps1')),
        ('block','Microsoft-Windows-Windows Defender','Microsoft-Windows-Windows Defender/Operational',1121,{'Process Name':'powershell.exe','Path':r'C:\Lab\training.ps1'}),
        ('reference',SECURITY,'Security',4688,dict(NewProcessName='notepad.exe',CommandLine='notepad.exe C:\\Lab\\powershell.exe.txt')),
    ]
    named={}
    for i,(name,provider,channel,event,fields) in enumerate(specimens,10):
        data=''.join('<Data Name="'+k+'">'+escape(v)+'</Data>' for k,v in fields.items())
        xml=f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{provider}"/><EventID>{event}</EventID><Channel>{channel}</Channel><TimeCreated SystemTime="2024-06-01T11:00:{i:02d}Z"/></System><EventData>{data}</EventData></Event>'
        value=normalize(xml,'a'*64,'training.evtx',i);insert_events(db,[value]);named[name]=value.id
    mft=ids[-1]
    db.execute('INSERT INTO mft_names VALUES (?,?,?,?,?,?,?,?)',(mft,'FN:0','parcel.exe',1,5,1,r'C:\Lab\parcel.exe','complete'))
    for i in range(8):add_timestamp(db,mft,dict(slot='SI:'+str(i),timestamp_utc='2024-06-01T09:59:46Z',original_value='133617959860000000',encoding='FILETIME',meaning='MFT '+('SI' if i<4 else 'FN')+' recorded time '+str(i),source='Synthetic',normalization_status='normalized'))
    db.commit();assert not db.execute('PRAGMA foreign_key_check').fetchone();db.close()
    return path,sid,{**named,'mft':mft,'browser':ids[-2]}


def run(root):
    from scripts.diagnose_collaborative import response
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    from forensic_assistant.conversational_ai.assistant import Assistant,render
    from forensic_assistant.conversational_ai.workspace import events,reconstruct
    root=Path(root);path,sid,ids=fixture(root);before=hashlib.sha256(path.read_bytes()).hexdigest()
    def respond(messages):
        if 'assistant-intent-v2' in messages[0]['content']:
            return response(json.dumps(dict(contract='assistant-intent-v2',intent='exploratory',candidate_ids=[],evidence_ref=None,clarification=None)))
        return response(json.dumps(dict(contract='assistant-explanation-v1',answer='The supplied records contain leads. Successful script effects remain unresolved; selection and coverage are incomplete.',status='partially_answered',context_question=None)))
    s=Session(authorize(path,[sid],'2024-06-01T00:00:00Z','2024-06-02T00:00:00Z',FAMILIES,'openai','scripted'),ScriptedProvider([respond]*20),lambda _:True)
    a=Assistant(s);turns=[]
    def ask(q,**kw):
        previous=s.used['requests'];v=a.ask(q,**kw);turns.append((q,v,s.used['requests']-previous));return v
    try:
        broad=ask('What suspicious activity occurred during the authorized window?')
        assert ids['suspicious'] in [p['evidence_id'] for p in broad['observations']]
        focused=ask('Were there any suspicious PowerShell executions during the investigation window?')
        assert turns[-1][2]==1 and focused['observations']
        assert all(p['artifact'] not in ('mft','registry','browser') for p in focused['observations'])
        for question in ['Find all recorded executions of powershell.exe.','Search for powershell.exe','Show recorded PowerShell executions','Retrieve powershell.exe observations']:
            answer=ask(question);assert turns[-1][2]==0 and answer['observations'] and answer['service']=='corroborate_incident'
        if answer['more_available']:
            choice=a.context()['suggestions'].index('matching_records')+1
            ask(str(choice),selection=choice);assert turns[-1][2]==0
        downloads=ask('List downloads');assert turns[-1][2]==0 and all(p['artifact']=='browser' for p in downloads['observations'])
        literal=dict(contract='assistant-intent-v1',intent='corroborate_incident',entities=[dict(artifact='mft',type='path',value=r'C:\Lab\parcel.exe',provenance='Explicit synthetic path')],evidence_id=None,time_reference='current_authorized_window',clarification='')
        mft=ask(r'C:\Lab\parcel.exe',structured=literal);text=render(mft)
        assert 'parcel.exe' in text and '133617959860000000' not in text
        assert 'command_line' not in a.context()['suggestions'] and 'parent_process' not in a.context()['suggestions']
        assert 'reconstructed_path' in render(mft,technical=True)
        ref=s.workspace.display_reference(ids['suspicious'])
        cmd=ask('Show the command line for '+ref);assert turns[-1][2]==0 and cmd['observations']
        ask('/context This is a synthetic authorized training exercise.');assert turns[-1][2]==0
        ask('Summarize our findings')
    finally:s.close()
    one=reconstruct(s.journal.path,root/'replay-one');two=reconstruct(s.journal.path,root/'replay-two')
    assert one==two and before==hashlib.sha256(path.read_bytes()).hexdigest() and s.worker.process.poll() is not None
    es=list(events(s.journal.path))
    # Default diagnostic omits questions, literal values, original fields and IDs.
    report=dict(version=__import__('forensic_assistant').__version__,checks=dict(replay_equal=True,evidence_unchanged=True,worker_closed=True,new_searches_without_inference=True,mft_identity_visible=True),
        turns=[e['data'] for e in es if e['kind']=='assistant_turn_metrics'],
        routing=[dict(origin=e['data']['origin'],objective=e['data']['value']['intent'],subject_types=sorted({v['type'] for v in e['data']['value']['entities']})) for e in es if e['kind']=='assistant_intent'],
        failures=[{k:e['data'].get(k) for k in ('tool','code','origin')} for e in es if e['kind']=='tool_failure'],
        operations=[dict(service=e['data']['name'],artifact=e['data'].get('arguments',{}).get('artifact'),argument_names=sorted(e['data'].get('arguments',{})),omitted_fields=e['data']['result'].get('fields_omitted'),coverage={k:v for k,v in e['data']['result'].get('coverage',e['data']['result'].get('content_search',{})).items() if type(v) in (bool,int,float)},seconds=e['data'].get('duration_seconds'),records=len(e['data']['result'].get('records',[])),fields=len(e['data']['result'].get('fields',[]))) for e in es if e['kind']=='tool_result'],
        ranking=[dict(selected=len(e['data']['selected_ids']),omitted=len(e['data']['omitted_ids']),reasons=[{k:v for k,v in r.items() if k!='evidence_id'} for r in e['data']['reasons']]) for e in es if e['kind']=='preliminary_selection'],
        caches=[{k:e['data'].get(k) for k in ('cache_hit','population_records','construction_seconds','filtering_seconds','rehydration_seconds','serialization_seconds','status')} for e in es if e['kind']=='preliminary_computation'],provider='Scripted; does not measure real model quality')
    (root/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    (root/'synthetic-conversation.txt').write_text('\n\n'.join(q+'\n'+render(v) for q,v,_ in turns),encoding='utf-8')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    os.environ['LOCALAPPDATA']=str(args.output.resolve())
    print(json.dumps(run(args.output),indent=2))
