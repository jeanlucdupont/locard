import pytest
from forensic_assistant.conversational_ai.assistant_temporal import duration,resolve_proposal
from forensic_assistant.conversational_ai.assistant import INTENTS


def proposal(seconds=300,**changes):
    t=dict(anchor_meaning='creation',window_seconds=seconds,duration_requested=True,interpret=False,families=['browser'],objective='browser_downloads')
    t.update(changes)
    return dict(contract='assistant-intent-v4',intent='activity_before',candidate_ids=[],evidence_ref=None,clarification=None,temporal=t)


def resolve(v,q,scope=None):
    return resolve_proposal(v,[],{},scope or dict(families=['browser','mft','evtx']),INTENTS,q)


@pytest.mark.parametrize('text,seconds',[('five minutes',300),('5 minutes',300),('half an hour',1800),('an hour',3600),('one and a half hours',5400),('1.5 hours',5400),('ninety seconds',90),('two hours and thirty minutes',9000),('2 hours and 30 minutes',9000)])
def test_semantic_duration(text,seconds):
    assert resolve(proposal(seconds),'Files downloaded during '+text+' before creation')['temporal']['window_seconds']==seconds


def test_decimal_numeric_check_and_conflicts():
    assert duration('1.5 hours')==5400
    assert duration('1 hour or 30 minutes') is None
    assert duration('one and 30 minutes') is None
    assert duration('1,5 hours') is None
    assert duration('2 hours and 30 minutes')==9000
    with pytest.raises(ValueError):resolve(proposal(18000),'during 1.5 hours')
    with pytest.raises(ValueError):resolve(proposal(None),'during a while before creation')


@pytest.mark.parametrize('seconds',[0,-1,True,1.5,float('inf'),10**100,'300'])
def test_invalid_duration_rejected(seconds):
    with pytest.raises(ValueError):resolve(proposal(seconds),'earlier activity')


def test_semantic_family_selection_and_explicit_authority():
    assert resolve(proposal(),'Were files downloaded before MFT creation?')['temporal']['families']==['browser']
    assert resolve(proposal(),'Were files downloaded before creation?')['temporal']['families']==['browser']
    with pytest.raises(ValueError):resolve(proposal(),'Only MFT activity before creation')
    with pytest.raises(ValueError):resolve(proposal(),'Files downloaded before creation',dict(families=['mft']))
    with pytest.raises(ValueError):resolve(proposal(families=['browser','registry']),'preceding activity')


def test_temporal_order_is_closed():
    from forensic_assistant.conversational_ai.contracts import arguments
    arguments('timeline',dict(artifact='browser',browser_kind='download',temporal_order='desc'))
    with pytest.raises(ValueError):arguments('timeline',dict(artifact='browser',temporal_order='desc; DROP TABLE evidence_records'))
    with pytest.raises(ValueError):arguments('search_evidence',dict(artifact='browser',temporal_order='desc'))


def test_crowded_production_diagnostic(tmp_path,monkeypatch):
    from scripts.diagnose_temporal_retrieval import run
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path/'profile'))
    assert all(run(tmp_path/'fixture').values())


def test_default_requires_no_requested_duration():
    assert resolve(proposal(None,duration_requested=False),'Were files downloaded immediately before creation?')['temporal']['window_seconds']==300
    with pytest.raises(ValueError):resolve(proposal(None,duration_requested=False),'Files downloaded during five minutes before creation')


def test_unsupported_objective_never_substitutes_timeline():
    from types import SimpleNamespace
    from forensic_assistant.conversational_ai.assistant_temporal import execute
    fake=SimpleNamespace(session=SimpleNamespace(scope={'families':['browser','mft','evtx']}),result=lambda service,status,**kw:dict(status=status,**kw))
    intent=resolve(proposal(objective='process_creation',families=['evtx']),'Process creation during five minutes before the event')
    result=execute(fake,'activity_before',intent,{},'Process creation during five minutes before the event')
    assert result['status']=='not_assessable' and 'No generic timeline' in result['answer_text']
