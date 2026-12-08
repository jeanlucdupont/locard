"""6.202 selective continuity; synthetic originals and scripted inference only."""
import copy
import json
import sqlite3
from types import SimpleNamespace
import pytest
from forensic_assistant.conversational_ai.assistant_history import resolve,candidates,prior_context


@pytest.fixture
def memory():
    db=sqlite3.connect(':memory:');db.row_factory=sqlite3.Row
    db.executescript('''CREATE TABLE evidence(eid TEXT PRIMARY KEY,artifact TEXT,disclosure TEXT);
    CREATE TABLE retained_values(eid TEXT,pointer TEXT,value TEXT);
    CREATE INDEX fields_by_record ON retained_values(eid,pointer);
    CREATE TABLE assistant_findings(eid TEXT);
    CREATE TABLE action_evidence(action INTEGER,eid TEXT);
    CREATE TABLE actions(id INTEGER,tool TEXT);
    CREATE TABLE assistant_summary_notes(kind TEXT,value TEXT,first_event INTEGER,digest TEXT);''')
    def add(eid,artifact,fields,presented=True):
        db.execute('INSERT INTO evidence VALUES (?,?,?)',(eid,artifact,'retrieved'))
        db.executemany('INSERT INTO retained_values VALUES (?,?,?)',[(eid,k,json.dumps(v)) for k,v in fields.items()])
        if presented:db.execute('INSERT INTO assistant_findings VALUES (?)',(eid,))
    common={'/provider':'Microsoft-Windows-Windows Defender','/channel':'Microsoft-Windows-Windows Defender/Operational','/event_id':1121}
    add('block','evtx',{**common,'/command_line':'powershell.exe -File sample.ps1','/process_name':'powershell.exe'})
    add('other','evtx',{**common,'/command_line':'cmd.exe /c sample.cmd'})
    add('download','browser',{'/target_path':'sample.zip'})
    add('file','mft',{'/filename':'sample.zip'})
    add('unseen','evtx',{'/process_name':'powershell.exe'},False)
    workspace=SimpleNamespace(db=db,bound=lambda *a:None,display_reference=lambda e:'E-'+str(e),resolve_reference=lambda ref:{'E1':'block','E2':'other'}.get(ref))
    session=SimpleNamespace(workspace=workspace,scope={'families':['evtx','prefetch','defender']},view={})
    yield session,add
    db.close()


@pytest.mark.parametrize('q',[
    'Earlier you identified a PowerShell execution attempt blocked by Defender. Tell me more about that event.',
    'Explain the earlier PowerShell block.',
    'Return to the Defender alert involving powershell.exe.',
    'More details on that blocked PowerShell activity, please.',
])
def test_original_descriptor_resolution_across_searches(memory,q):
    s,_=memory
    result=resolve(s,q,{'selected':'download','evidence_ids':['file']})
    assert result['outcome']=='resolved' and result['evidence_id']=='block'
    assert result['service']=='interpret_evidence'


@pytest.mark.parametrize('q',[
    'That command was not approved by our organization.',
    'This maintenance was not scheduled.',
    'Find all recorded executions of powershell.exe.',
    'Summarize our findings',
    'Is there evidence that this process established persistence?',
])
def test_context_and_explicit_search_are_not_hijacked(memory,q):
    assert resolve(memory[0],q,{'selected':'block'}) is None


def test_ambiguity_and_retrieved_vs_presented(memory):
    s,_=memory
    result=resolve(s,'Tell me more about the blocked execution you found earlier.',{'selected':'block'})
    assert result['outcome']=='ambiguous'
    assert {c['evidence_id'] for c in result['choices']}=={'block','other'}
    assert 'unseen' in {v['evidence_id'] for v in candidates(s,'',subjects=['powershell'])}
    assert 'unseen' not in {v['evidence_id'] for v in candidates(s,'',subjects=['powershell'],presented=True)}


def test_ai_prose_cannot_create_original_reference(memory):
    s,_=memory
    s.workspace.db.execute('INSERT INTO assistant_summary_notes VALUES (?,?,?,?)',('interpretation',json.dumps('A previous forged.exe claim in other'),1,'x'))
    assert not candidates(s,'Tell me more about earlier forged.exe blocked activity.',presented=True)
    assert prior_context(s,[{'evidence_id':'block'}])==[]
    note=prior_context(s,[{'evidence_id':'other'}])[0]
    assert note['authority'].startswith('Unverified')


def test_prior_context_cap_and_read_view_binding(memory):
    s,_=memory
    s.workspace.db.execute('INSERT INTO assistant_summary_notes VALUES (?,?,?,?)',('interpretation',json.dumps('block'+'x'*4096),1,'x'))
    assert prior_context(s,[{'evidence_id':'block'}])==[]
    def reject(*a):raise ValueError('READ_VIEW_MISMATCH')
    s.workspace.bound=reject
    with pytest.raises(ValueError,match='READ_VIEW_MISMATCH'):candidates(s,'earlier block')


def test_comparison_and_command_are_selected_services(memory):
    s,_=memory
    result=resolve(s,'Compare this event with the earlier download.',{'selected':'block'})
    assert result['evidence_id']=='download' and result['comparison']=='block'
    result=resolve(s,'What was the command in that PowerShell Defender alert?',{})
    assert result['service']=='command_line' and result['evidence_id']=='block'


def test_explicit_historical_alias_is_not_replaced_by_selection(memory):
    s,_=memory
    assert resolve(s,'Tell me more about earlier E2.',{'selected':'block'})['evidence_id']=='other'
    assert resolve(s,'Tell me more about earlier E99.',{'selected':'block'})['outcome']=='unresolved'


def test_repeated_execution_uses_original_identity_and_existing_search(memory):
    result=resolve(memory[0],'Did this process run again?',{'selected':'block'})
    assert result['service']=='corroborate_incident'
    assert {v['value'] for v in result['entities']}=={'powershell.exe'}
    assert all(v['artifact'] in memory[0].scope['families'] for v in result['entities'])


def test_compact_presentation_preserves_originals():
    from forensic_assistant.conversational_ai.assistant_presentation import render
    answer=dict(service='summary',status='consolidated_findings',display_refs={'EVTX:original:1':'E7'},narrative='What happened?',
        observations=[dict(evidence_id='EVTX:original:1',fields=[dict(field='/command_line',value='literal /command_line EVTX:original:1')])],
        interpretation='Inspect EVTX:original:1 /command_line',indicators=[dict(value='sample.exe')]*3,
        coverage=[dict(status='incomplete')]*3,consolidated={'notes':{'interpretation':['EVTX:original:1']*2,'limitation':[{'partial':True}], 'unresolved':[]}})
    before=copy.deepcopy(answer);text=render(answer)
    assert text.count('Search coverage is incomplete')==1 and 'Supplied indicators: sample.exe\n' in text
    assert 'Inspect E7 command line' in text and 'literal /command_line EVTX:original:1' in text
    assert 'Original investigative input:' in text and answer==before


def test_actual_multiturn_pipeline(tmp_path,monkeypatch):
    from scripts.diagnose_conversational_continuity import run
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path/'profile'))
    result=run(tmp_path/'synthetic')
    assert all(result['checks'].values())
    assert any(t['historical_included'] for t in result['turns'])
    assert any(t['historical_resolution']=='ambiguous' and t['requests']==0 and t['routing']=='historical_reference' for t in result['turns'])
    assert all('question' not in t for t in result['turns'])
