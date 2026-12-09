import pytest
from forensic_assistant.conversational_ai.assistant_files import plan
from forensic_assistant.conversational_ai.assistant_temporal import anchors,duration,resolve_proposal

@pytest.mark.parametrize('question',[
 'What happened before this was created?', 'What happened after this was created?',
 'Where could this file have come from?', 'How might the earlier download relate to this script?',
 'What preceded creation? Could earlier activity explain its origin?', 'What events led to the file creation?'])
def test_rich_questions_decline_file_fast_path(question):
 assert plan(None,question,{}) is None

def test_temporal_anchors_preserve_meanings_and_uncertainty():
 def f(pointer,value,meaning,**kw):return dict(field=pointer,value=value,timestamp_meaning=meaning,**kw)
 page=dict(evidence_id='synthetic',artifact='mft',fields=[f('/timestamp_utc','2024-01-01T00:00:00Z','Record summary; Created'),f('/timestamps/0/timestamp_utc','2024-01-01T00:00:00Z','MFT SI Created'),f('/timestamps/1/timestamp_utc','2024-01-01T00:00:00+00:00','MFT FN Created'),f('/timestamps/2/timestamp_utc','2024-01-02T00:00:00Z','MFT Modified')])
 assert len(anchors(page,'creation'))==1 and len(anchors(page,'creation')[0]['fields'])==2
 assert len(anchors(page,'modification'))==1
 page['fields'][2]['value']='2024-01-01T00:01:00Z';assert len(anchors(page,'creation'))==2
 page['fields'][2]['truncated']=True;assert len(anchors(page,'creation'))==1

def test_duration_preserved_not_invented():
 assert duration('Look 15 minutes before')==900
 with pytest.raises(ValueError):duration('Look ten minutes before')

def test_production_temporal_diagnostic(tmp_path,monkeypatch):
 from scripts.diagnose_temporal_objectives import run
 monkeypatch.setenv('LOCALAPPDATA',str(tmp_path/'profile'))
 assert all(run(tmp_path/'fixture').values())


def test_model_objective_cannot_invent_duration_or_scope():
 from forensic_assistant.conversational_ai.assistant import INTENTS
 from forensic_assistant.conversational_ai.assistant_intake import IntakeError
 base=dict(contract='assistant-intent-v3',intent='activity_before',candidate_ids=[],evidence_ref=None,clarification=None,temporal=dict(anchor_meaning='creation',window_seconds=None,interpret=True,families=[],objective='possible_origin'))
 scope=dict(families=['mft','evtx','browser'])
 assert resolve_proposal(base,[],{},scope,INTENTS,'What preceded creation?')['temporal']['window_seconds']==300
 import copy
 for temporal in (dict(window_seconds=900),dict(families=['browser']),dict(families=['unknown']),dict(families=[{}]),dict(objective='causal_proof')):
  value=copy.deepcopy(base);value['temporal'].update(temporal)
  with pytest.raises(IntakeError):resolve_proposal(value,[],{},scope,INTENTS,'What preceded creation?')
 value=copy.deepcopy(base);value['temporal']['families']=['browser']
 assert resolve_proposal(value,[],{},scope,INTENTS,'What browser activity preceded creation?')['temporal']['families']==['browser']
 with pytest.raises(IntakeError):resolve_proposal(base,[],{},scope,INTENTS,'What Registry activity preceded creation?')

def test_missing_meaning_and_unknown_clock_not_an_anchor():
 page=dict(evidence_id='fixture',artifact='mft',fields=[dict(field='/timestamps/0/timestamp_utc',value='2024-01-01T00:00:00',timestamp_meaning='MFT SI Created')])
 assert not anchors(page,'creation')
 page['fields'][0]['value']='2024-01-01T00:00:00Z';page['fields'][0]['timestamp_meaning']='MFT SI Accessed'
 assert not anchors(page,'creation')
