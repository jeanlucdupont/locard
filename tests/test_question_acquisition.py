"""Question/entity/constraint invariants and real synthetic acquisition pipeline."""
import copy,json
from types import SimpleNamespace
import pytest
from forensic_assistant.conversational_ai.assistant_files import plan,indicators,related
from forensic_assistant.conversational_ai.assistant_intake import IntakeError,extract
from forensic_assistant.conversational_ai.contracts import FAMILIES,arguments
from test_conversational_continuity import memory

@pytest.mark.parametrize('q,family,kind,value',[
 ('Find all filesystem records for sample.ps1.','mft','filename','sample.ps1'),
 ('Find files named helper.vbs.','mft','filename','helper.vbs'),
 ('When was record.pdf created?','mft','filename','record.pdf'),
 ('Search for archive.zip',None,'filename','archive.zip'),
 (r'Show filesystem metadata for C:\ProgramData\sample.ps1','mft','path',r'C:\ProgramData\sample.ps1'),
 ('Show filesystem metadata for "C:\\Work Area\\note.txt"','mft','path',r'C:\Work Area\note.txt'),
 ('Show filesystem metadata for C:/Data/note.txt','mft','path','C:/Data/note.txt'),
 ('Find browser records for sample.ps1','browser','filename','sample.ps1'),
])
def test_literal_objective_preserves_constraint(q,family,kind,value):
 s=SimpleNamespace(scope=dict(families=FAMILIES,source_ids=['s'],start='a',end='b',temporal_policy='x'))
 p=plan(s,q,{})
 assert p['constraint']==family and p['subject']['type']==kind and p['subject']['value']==value
 for i in indicators(p):
  arguments('search_evidence',dict(artifact=i['artifact'],limit=3,**{i['type']:i['value']}))
  assert not(i['artifact']=='evtx' and i['type']=='object_basename')

def test_scope_exclusion_and_entity_ambiguity():
 s=SimpleNamespace(scope=dict(families=['evtx'],source_ids=['s'],start='a',end='b',temporal_policy='x'))
 with pytest.raises(IntakeError,match='authorization_limitation'):plan(s,'Find filesystem records for note.txt',{})
 with pytest.raises(IntakeError):plan(s,'Find filesystem and browser records for note.txt',{})
 assert plan(s,'Find files named a.txt and b.txt',{})['unresolved']
 with pytest.raises(IntakeError):plan(s,'Find files named note.txt outside the window',{})

def test_wrong_scripted_continuation_rejected_without_dispatch():
 from forensic_assistant.conversational_ai.assistant_intake import resolve_v2
 from forensic_assistant.conversational_ai.assistant import INTENTS
 from forensic_assistant.conversational_ai.assistant_routing import compatible
 q='Find all filesystem records for other.ps1.'
 wrong=dict(contract='assistant-intent-v2',intent='matching_records',candidate_ids=[],evidence_ref=None,clarification=None)
 intent=resolve_v2(wrong,extract(q)['items'],{},dict(families=FAMILIES),INTENTS)
 with pytest.raises(IntakeError):compatible(q,intent,dict(search_id='old',entities=[dict(artifact='evtx',type='process_exact',value='admin.exe')]),'model_proposal')

def test_related_entities_use_original_tokens_not_ai_prose(memory):
 s,add=memory
 s.scope.update(families=FAMILIES,source_ids=['s'],start='a',end='b',temporal_policy='x')
 p=plan(s,'When was the script created?',{'selected':'block'})
 assert p['subject']['value']=='sample.ps1' and p['subject']['evidence_id']=='block' and p['constraint']=='mft'
 s.workspace.db.execute('INSERT INTO assistant_summary_notes VALUES (?,?,?,?)',('interpretation',json.dumps('The script is invented.ps1'),1,'fake'))
 assert related(s,'block',script=True)==p['subjects']
 s.workspace.db.execute('INSERT INTO retained_values VALUES (?,?,?)',('block','/other_path',json.dumps(r'C:\Different\other.ps1')))
 assert plan(s,'When was the script created?',{'selected':'block'})['unresolved']

def test_repeated_context_question_is_not_redisplayed(memory,monkeypatch):
 from forensic_assistant.conversational_ai.assistant_collaboration import explain
 from forensic_assistant.conversational_ai import assistant_collaboration as c,assistant_io
 monkeypatch.setattr(c,'context_items',lambda *a:{'items':[]})
 monkeypatch.setattr(assistant_io,'infer',lambda *a:json.dumps(dict(contract='assistant-explanation-v1',answer='Unverified interpretation',status='inconclusive',context_question='Was this scheduled maintenance?')))
 ctx={};s=memory[0]
 first=explain(s,'q',[],[],ctx,derived=[{}]);second=explain(s,'q2',[],[],ctx,derived=[{}])
 assert first['context_question'] and second['context_question'] is None and second['context_question_suppressed']
 assert ctx['pending_context_question']=='Was this scheduled maintenance?'

def test_original_worker_rejects_invalid_evtx_basename_and_valid_plans_work(tmp_path):
 from scripts.diagnose_question_acquisition import fixture
 from forensic_assistant.database.db import connect
 from forensic_assistant.conversational_ai.contracts import authorize
 from forensic_assistant.conversational_ai.tools import Tools
 path,sid,ids=fixture(tmp_path);db=connect(path)
 scope=authorize(path,[sid],'2024-06-01T00:00:00Z','2024-06-02T00:00:00Z',FAMILIES,'openai','scripted')
 tools=Tools(db,scope)
 try:
  with pytest.raises(ValueError,match='Invalid object discovery scope'):tools.execute('search_evidence',dict(artifact='evtx',object_basename='harbor.ps1'))
  row=tools.execute('search_evidence',dict(artifact='prefetch',object_basename='harbor.ps1'))['records'][0]
  deep=tools.preliminary_original(dict(evidence_id=row['evidence_id'],limit=40))
  assert any(f['value']==r'C:\Lab\harbor.ps1' for f in deep['fields'])
  assert any(b['role']=='referenced_file' and b['original_available'] for b in deep['match_basis'])
  for b in deep['match_basis']:
   for ptr in b['original_fields']:assert any(f['field']==ptr for f in deep['fields'])
 finally:db.close()

@pytest.mark.parametrize('query',['Find filesystem records for note.txt',r'Show filesystem metadata for C:\Data\note.txt'])
def test_rejection_is_not_negative_evidence(tmp_path,monkeypatch,query):
 from scripts.diagnose_question_acquisition import fixture
 from forensic_assistant.conversational_ai.contracts import authorize
 from forensic_assistant.conversational_ai.service import Session
 from forensic_assistant.conversational_ai.provider import ScriptedProvider
 from forensic_assistant.conversational_ai.assistant import Assistant,render
 from forensic_assistant.investigation_ai.runner import WorkerError
 path,sid,_=fixture(tmp_path);s=Session(authorize(path,[sid],'2024-06-01T00:00:00Z','2024-06-02T00:00:00Z',FAMILIES,'openai','scripted'),ScriptedProvider([]),lambda _:True)
 real=s.worker.call
 def reject(name,args=None,**kw):
  if name=='search_evidence':
   e=WorkerError('TOOL_REJECTED');e.code='TOOL_REJECTED';e.recoverable=True;e.view=s.view;raise e
  return real(name,args,**kw)
 monkeypatch.setattr(s.worker,'call',reject)
 try:
  answer=Assistant(s).ask(query)
  assert answer['status']=='search_rejected' and not answer['observations'] and s.used['requests']==0
  assert 'Search rejected' in render(answer)
  assert len(answer['retrieval_stages'])==1
 finally:s.close()

def test_end_to_end(tmp_path,monkeypatch):
 from scripts.diagnose_question_acquisition import run
 monkeypatch.setenv('LOCALAPPDATA',str(tmp_path/'profile'))
 r=run(tmp_path/'fixture');assert all(r['checks'].values()) and r['failures']==[{'tool':'search_evidence','code':'TOOL_REJECTED'}]
 assert r['cache_hits']>0


def test_path_correspondence_is_qualified_and_preserves_originals():
 from forensic_assistant.conversational_ai.assistant_files import assess_paths
 selection=dict(requested_path=r'C:\Data\sample.ps1',method='basename_candidate')
 def page(value,**flags):return dict(evidence_id='synthetic',artifact='mft',fields=[dict(field='/objects/0/original',value=value,**flags)])
 cases=[(r'\Data\sample.ps1','matching_hierarchy_volume_unverified'),(r'D:\Data\sample.ps1','matching_hierarchy_different_or_unverified_volume'),(r'\Elsewhere\sample.ps1','different_directory_hierarchy'),(r'\DATA~1\sample.ps1','partial_or_unresolved_path')]
 for value,category in cases:
  result=assess_paths([page(value)],selection)[0]
  assert result['recorded_paths'][0]['category']==category
  assert result['recorded_paths'][0]['original']==value and result['requested_path']==selection['requested_path']
 assert assess_paths([page(r'\Data\sample.ps1',truncated=True)],selection)[0]['recorded_paths'][0]['category']=='partial_or_unresolved_path'

 # A matching string cannot erase an explicitly incomplete reconstruction.
 partial=page(r'\Data\sample.ps1');partial['fields'].append(dict(field='/detail/names/0/path_status',value='missing_parent'))
 assert not assess_paths([partial],selection)[0]['suitable_for_qualified_chronology']
 for wording in ('exact-only','exact path only','only exact'):
  scope=SimpleNamespace(scope=dict(families=FAMILIES,source_ids=['s'],start='a',end='b',temporal_policy='x'))
  assert plan(scope,'Show '+wording+' filesystem metadata for "C:\\Data\\sample.ps1"',{})['exact_only']
