import json
from types import SimpleNamespace
import pytest
from forensic_assistant.conversational_ai.assistant_intake import extract
from forensic_assistant.conversational_ai.assistant_objectives import route,rank_candidates,applicable
from forensic_assistant.conversational_ai.contracts import FAMILIES


@pytest.mark.parametrize('question',[
    'Find all recorded executions of powershell.exe.', 'Search for powershell.exe',
    'Show recorded PowerShell executions', 'List reviewer.exe observations',
    'Retrieve executions of "C:\\Windows\\reviewer.exe"', 'Search for C:/Windows/reviewer.exe',
])
def test_explicit_new_executable_search(question):
    value,origin=route(question,extract(question)['items'],dict(families=FAMILIES),None)
    assert origin=='direct_literal_request'
    assert value['intent']=='corroborate_incident'
    assert {e['type'] for e in value['entities']}=={'process_exact','evtx_text','defender_text'}
    assert all(e['artifact'] in ('evtx','prefetch','defender') for e in value['entities'])


@pytest.mark.parametrize('q',['Were there any suspicious PowerShell executions?','What suspicious PowerShell activity occurred?', 'Were suspicious PowerShell commands recorded?'])
def test_focused_objective_interprets_only_after_subject_retrieval(q):
    value,origin=route(q,[],dict(families=FAMILIES),None)
    assert origin=='direct_interpretation_request'
    assert {e['value'] for e in value['entities']}=={'powershell.exe','pwsh.exe'}
    assert route('Did it execute?',[],dict(families=FAMILIES),None) is None


@pytest.mark.parametrize('q',['Find powershell.exe outside the window','Show powershell.exe but not admin activity','Search for powershell.exe tomorrow'])
def test_unrecognized_scope_or_exclusions_are_not_silently_discarded(q):
    assert route(q,extract(q)['items'],dict(families=FAMILIES),None) is None


def test_registered_command_reference_and_downloads():
    w=SimpleNamespace(resolve_reference=lambda r:'known' if r=='E4' else None)
    value,_=route('Show the command line for E4',[],dict(families=FAMILIES),w)
    assert value['evidence_id']=='known' and value['intent']=='command_line'
    value,_=route('List all downloads',[],dict(families=FAMILIES),w)
    assert value['entities'][0]['type']=='browser_kind'


def test_ranking_does_not_drop_fifth_relevant_candidate_for_diversity():
    rows=[('search_evidence',dict(evidence_id=str(i),fields=[dict(value='x')])) for i in range(5)]
    rows[-1]=('discover_security_signals',dict(evidence_id='4',kind='recorded_security_alert',original_fields=[]))
    ids,reasons=rank_candidates(rows)
    assert ids[0]=='4' and len(ids)==5
    assert rank_candidates(list(reversed(rows)))==(ids,reasons)


def test_mft_actions_and_plain_original_separation():
    from forensic_assistant.conversational_ai.assistant_presentation import render
    page=dict(evidence_id='m',artifact='mft',fields=[dict(field='/detail/names/0/filename',value='training.zip'),
        dict(field='/timestamps/0/original_value',value='133000000000000000'),
        dict(field='/timestamps/0/timestamp_utc',value='2024-01-01T00:00:00Z',timestamp_meaning='SI Created'),
        dict(field='/timestamps/1/timestamp_utc',value='2024-01-01T00:00:00Z',timestamp_meaning='FN Created')])
    assert 'parent_process' not in applicable([page]) and 'command_line' not in applicable([page])
    answer=dict(service='corroborate_incident',status='matching_indicator_found',observations=[page],display_refs={'m':'E1'})
    plain=render(answer)
    assert 'training.zip' in plain and plain.count('2024-01-01T00:00:00Z')==1
    assert 'SI Created' in plain and 'FN Created' in plain
    assert '133000000000000000' not in plain and '133000000000000000' in render(answer,technical=True)


def test_real_collaborative_path_offline(tmp_path,monkeypatch):
    from scripts.diagnose_routing_retrieval import run
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path/'profile'))
    report=run(tmp_path/'acceptance')
    assert all(report['checks'].values())
    assert report['operations'] and report['ranking']


def test_existing_process_semantics_and_explicit_basename(tmp_path):
    from scripts.diagnose_routing_retrieval import fixture
    from forensic_assistant.database.db import connect
    from forensic_assistant.retrieval.evidence import EvidenceQueries
    path,sid,ids=fixture(tmp_path/'fixture');db=connect(path)
    try:
        query=EvidenceQueries(db)
        args=dict(artifact='evtx',source_scope=sid,start='2024-06-01T00:00:00Z',end='2024-06-02T00:00:00Z',limit=20)
        exact={r['id'] for r in query.search(**args,process_exact='POWERSHELL.EXE').records}
        old={r['id'] for r in query.search(**args,process='powershell.exe').records}
        full={r['id'] for r in query.search(**args,process_exact='C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe').records}
        assert ids['ordinary'] in exact and exact==old
        assert ids['administrative'] in exact and ids['administrative'] not in full
        assert ids['suspicious'] in full and ids['reference'] not in exact
        scripts={r['id'] for r in query.search(**args,powershell=True,event_id=4104).records}
        assert ids['script'] in scripts
        assert ids['script'] not in exact
    finally:db.close()


def test_original_identity_parent_and_matching_clock_survive_field_budget(tmp_path):
    from scripts.diagnose_routing_retrieval import fixture
    from forensic_assistant.database.db import connect
    from forensic_assistant.conversational_ai.contracts import authorize
    from forensic_assistant.conversational_ai.tools import Tools
    path,sid,ids=fixture(tmp_path/'fixture');db=connect(path)
    try:
        scope=authorize(path,[sid],'2024-06-01T00:00:00Z','2024-06-02T00:00:00Z',FAMILIES,'openai','scripted')
        tools=Tools(db,scope);tools.known.update(ids.values())
        process=tools.preliminary_original(dict(evidence_id=ids['suspicious'],limit=12))
        fields={f['field']:f['value'] for f in process['fields']}
        assert fields['/parent_process_name']=='wscript.exe' and '-EncodedCommand' in fields['/command_line']
        mft=tools.preliminary_original(dict(evidence_id=ids['mft'],limit=12))
        assert any(f['field'].endswith('/filename') and f['value']=='parcel.exe' for f in mft['fields'])
        assert any(f['field'].endswith('/reconstructed_path') for f in mft['fields'])
        assert any(f.get('timestamp_meaning') for f in mft['fields'])
        assert any(f['field'].endswith('/path_status') for f in mft['fields'])
        assert all(len(p['fields'])<=12 for p in (process,mft))
    finally:db.close()


def test_repeated_explicit_search_replaces_selection_not_history(tmp_path):
    from test_investigative_progress import session_for
    from forensic_assistant.conversational_ai.assistant import Assistant
    s,_,_=session_for(tmp_path,[]);a=Assistant(s)
    try:
        first=a.ask('Search for reviewer.exe')
        eid=first['observations'][0]['evidence_id'];alias=s.workspace.display_reference(eid)
        a.ask('Select prior result',reference=alias)
        assert a.context()['selected']==eid
        old=a.context()['search_id']
        again=a.ask('Search for reviewer.exe')
        assert again['observations'] and a.context()['search_id']!=old
        assert a.context()['selected'] is None
        assert s.workspace.display_reference(eid)==alias and s.used['requests']==0
    finally:s.close()
