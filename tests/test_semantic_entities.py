import pytest
from forensic_assistant.conversational_ai.assistant_intake import extract,IntakeError
from forensic_assistant.conversational_ai.assistant_files import plan
from forensic_assistant.conversational_ai.assistant_entities import resolve
from forensic_assistant.conversational_ai.assistant import INTENTS


@pytest.mark.parametrize('name',['Harbor Field Notes.v3.zip','Donn\u00e9es \u00e9t\u00e9.v2.pdf','Release.Bundle.2024.msi','\u6f14\u7fd2 \u8cc7\u6599.docx','utility setup.exe','C:\\Work Area\\Donn\u00e9es; notes,v2.zip'])
def test_complete_quoted_literals(name):
    q='Find all recorded references to "'+name+'".'
    items=extract(q)['items']
    assert len(items)==1 and items[0]['value']==name
    assert q[items[0]['start']:items[0]['end']]==name
    assert items[0]['type'] in ('filename','executable','path')


@pytest.mark.parametrize('literal',['Complete Name.unregistered','Bad * Name.zip','Context before a tail.zip'])
def test_quoted_entity_never_replaced_by_tail(literal):
    items=extract('Find "'+literal+'"')['items']
    assert len(items)==1 and items[0]['value']==literal


@pytest.mark.parametrize('q',[
 'Is there any evidence that the downloaded ZIP file was opened or extracted, or that any files appeared as a result?',
 'Was the downloaded archive opened?', 'What happened to the installer we found earlier?',
 'Was the executable associated with the same user activity?',
 'Find records for "Field Notes.zip" and explain whether the delivery mechanism is plausible.',
 'What evidence would support or contradict the proposed delivery mechanism?'])
def test_incomplete_fast_path_does_not_acquire_selected_entity(q):
    assert plan(None,q,{'selected':'unrelated'}) is None


def proposal(**kw):
    v=dict(contract='assistant-intent-v5',intent='file_interaction',candidate_ids=[],historical_ids=['H1'],evidence_ref=None,evidence_refs=[],families=[],clarification=None,temporal=None)
    v.update(kw);return v


def test_reference_validation_and_explicit_entity_constraints():
    history=dict(items=[dict(id='H1',value=r'C:\Lab\Field Notes.zip',type='path',evidence_id='original',field='/target_path',retained_id='retained')])
    scope=dict(families=['browser','mft','evtx']);refs={'E1':'original','E2':'script'}
    r=resolve(proposal(),[],history,refs,scope,INTENTS,'Was the downloaded archive used?')
    assert r['subject']['evidence_id']=='original'
    for wrong in [dict(historical_ids=['H9']),dict(families=['registry']),dict(evidence_refs=['E99']),dict(historical_ids=['H1','H1']),dict(temporal={})]:
        with pytest.raises(IntakeError):resolve(proposal(**wrong),[],history,refs,scope,INTENTS,'question')
    current=extract('Find "Other Notes.zip"')['items']
    with pytest.raises(IntakeError):resolve(proposal(),current,history,refs,scope,INTENTS,'Find "Other Notes.zip"')
    with pytest.raises(IntakeError):resolve(proposal(families=['browser']),[],history,refs,scope,INTENTS,'Search only MFT references')
    both=resolve(proposal(intent='interpret_evidence',historical_ids=[],evidence_refs=['E1','E2']),[],history,refs,scope,INTENTS,'Are these related?')
    assert both['evidence_ids']==['original','script'] and both['evidence_id'] is None
    literals=extract('Relate "Field Notes.zip" and "script.ps1"')['items']
    history['items'].append(dict(id='H2',value='script.ps1',type='filename',evidence_id='script',field='/filename',retained_id='second'))
    named=resolve(proposal(intent='interpret_evidence',historical_ids=[],evidence_refs=['E1','E2']),literals,history,refs,scope,INTENTS,'Relate the supplied filenames')
    assert named['validated_explicit_entities']==['Field Notes.zip','script.ps1']
    with pytest.raises(IntakeError,match='incompatible_entity'):
        resolve(proposal(intent='interpret_evidence',historical_ids=[],evidence_refs=['E1']),literals,history,refs,scope,INTENTS,'Relate the supplied filenames')


def test_production_historical_entity_diagnostic(tmp_path,monkeypatch):
    from scripts.diagnose_historical_entities import run
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path/'profile'))
    assert all(run(tmp_path/'fixture').values())


@pytest.mark.parametrize('name',['Browser Notes.zip','Registry Data.v2.pdf','Préfetch notes.docx'])
def test_literal_words_do_not_become_artifact_constraints(name):
    from types import SimpleNamespace
    session=SimpleNamespace(scope=dict(families=['mft','browser'],source_ids=['s'],start='a',end='b',temporal_policy='p'))
    value=plan(session,'Find all recorded references to "'+name+'"',{})
    assert value['subject']['value']==name and value['families']==['mft','browser']


def test_two_objectives_are_not_one_file_calculation():
    assert plan(None,'When was the script created and modified?',{}) is None


@pytest.mark.parametrize('change',[{'read_view_id':'wrong'}, {'value':'invented.zip'}, {'field':'/wrong'}, {'evidence_id':'other'}, {'original_event':99}])
def test_routing_disclosure_rejects_forged_original(change):
    import sqlite3,json
    from types import SimpleNamespace
    from forensic_assistant.conversational_ai.assistant_entities import record_exposure
    from forensic_assistant.conversational_ai.workspace import signature,encoded
    db=sqlite3.connect(':memory:');db.row_factory=sqlite3.Row
    db.execute('CREATE TABLE retained_values(id,eid,pointer,value,origin)')
    db.execute('INSERT INTO retained_values VALUES (?,?,?,?,?)',('r','eid','/target',encoded('notes.zip'),2))
    item=dict(retained_id='r',evidence_id='eid',field='/target',value='notes.zip',original_event=2)
    packet=dict(contract='assistant-routing-entities-v1',read_view_id=signature({}),items=[item])
    if 'read_view_id' in change:packet.update(change)
    else:item.update(change)
    try:
        with pytest.raises(ValueError,match='ROUTING_ENTITY_'):
            record_exposure(SimpleNamespace(db=db,meta=lambda _:json.dumps({})),packet,3)
    finally:db.close()


def test_oversized_literal_cannot_fall_back_to_history(tmp_path,monkeypatch):
    from scripts.diagnose_question_acquisition import fixture
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    from forensic_assistant.conversational_ai.assistant import Assistant
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path/'profile'))
    path,sid,_=fixture(tmp_path/'fixture')
    session=Session(authorize(path,[sid],'2024-06-01T00:00:00Z','2024-06-02T00:00:00Z',FAMILIES,'openai','scripted'),ScriptedProvider([]),lambda _:True)
    try:
        assistant=Assistant(session)
        assistant.ask('Find filesystem records for harbor.ps1')
        before=(session.used['requests'],session.used['operations'])
        answer=assistant.ask('Find all recorded references to "'+'x'*512+'.zip"')
        assert answer['rejection_category']=='candidate_limit'
        assert (session.used['requests'],session.used['operations'])==before
    finally:session.close()
