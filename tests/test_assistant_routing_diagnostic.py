"""No inference: scripted proposal validation and production diagnostic expectations."""
import json
import pytest
from test_investigative_progress import session_for
from test_conversational_ai import reply
from test_assistant_intake import v2
from forensic_assistant.conversational_ai.assistant import Assistant
from forensic_assistant.conversational_ai.assistant_routing import classify,compatible
from forensic_assistant.conversational_ai.assistant_intake import IntakeError
from scripts.diagnose_assistant_intents import CASES,evaluate

def test_diagnostic_catalog_and_production_classification(tmp_path):
    # All standard diagnostic questions use the same production infer + canonical resolver.
    responses=[reply(json.dumps(v2(expected,ids=['C1'] if expected=='corroborate_incident' else []))) for _,expected,_ in CASES]
    s,_,_=session_for(tmp_path,responses);a=Assistant(s)
    try:
        first=a.ask('Search for the process reviewer.exe.')
        a.ask('Select',reference=first['display_refs'][first['observations'][1]['evidence_id']])
        baseline=a.context();before=s.used['operations']
        for question,expected,state in CASES:
            context=dict(baseline)
            if state=='new':context.update(search_id=None,selected=None,explicit_selected=None,entities=[],evidence_ids=[],candidate_context=[])
            if state=='unselected':context.update(selected=None,explicit_selected=None)
            result=evaluate(s,context,question,expected)
            assert result['classification'] in ('correct_intent','correct_unsupported','appropriate_clarification'),result
        assert s.used['operations']==before and s.used['requests']==len(CASES)
    finally:s.close()

def test_refusal_wrong_refs_and_selection_survive(tmp_path):
    s,_,_=session_for(tmp_path,[reply(json.dumps(v2('parent_process',ref='E999'))),reply(json.dumps(v2('clarification')))]);a=Assistant(s)
    try:
        first=a.ask('Search for the process reviewer.exe.');eid=first['observations'][1]['evidence_id'];a.ask('Select',reference=first['display_refs'][eid])
        before=s.used['operations']
        bad=a.ask('Please identify the recorded launcher')
        assert bad['rejection_category']=='invalid_evidence_reference'
        assert a.ask('Please clarify it')['status']=='not_assessable'
        assert a.context()['selected']==eid and s.used['operations']==before
        a.ask('Search for the process reviewer.exe.');assert a.context()['selected']==eid
    finally:s.close()

def test_continuation_expired_scope_never_calls_worker(tmp_path,monkeypatch):
    from forensic_assistant.conversational_ai import contracts
    s,_,_=session_for(tmp_path,[]);a=Assistant(s)
    try:
        a.ask('Search for the process reviewer.exe.');used=s.used['operations']
        def denied(*args,**kwargs):raise ValueError('expired synthetic scope')
        with monkeypatch.context() as patch:
            patch.setattr(contracts,'check',denied)
            with pytest.raises(ValueError,match='expired synthetic scope'):a.ask('/more')
        assert s.used['operations']==used
    finally:s.close()

def test_failed_continuation_retains_cursor_and_selection(tmp_path,monkeypatch):
    from forensic_assistant.conversational_ai import assistant_search
    s,_,_=session_for(tmp_path,[]);a=Assistant(s)
    try:
        first=a.ask('Search for the process reviewer.exe.');eid=first['observations'][1]['evidence_id'];a.ask('Select',reference=first['display_refs'][eid])
        old=a.context()['search_cursors']
        with monkeypatch.context() as patch:
            patch.setattr(assistant_search,'operation',lambda *a,**k:dict(operation_failed=True,records=[],limitations=['synthetic failure']))
            assert a.ask('/more')['status']=='search_failed'
        assert a.context()['search_cursors']==old and a.context()['selected']==eid
    finally:s.close()

def test_new_entity_cannot_reuse_previous_selection():
    context=dict(search_id='synthetic',entities=[dict(value='old.exe')])
    for kind in ('command_line','matching_records'):
        proposal=dict(intent=kind,entities=[],evidence_id=None)
        with pytest.raises(IntakeError,match='ambiguous_candidate'):
            compatible('Show '+kind+' for new.exe',proposal,context,'model_proposal')

def test_large_population_stays_paged(tmp_path):
    from scripts.diagnose_investigative_memory import synthetic_case
    from forensic_assistant.database.db import connect,insert_events
    from forensic_assistant.ingest.normalize import normalize,SECURITY
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    path,sid,_=synthetic_case(tmp_path);db=connect(path)
    for n in range(20,60):
        xml=f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{SECURITY}"/><EventID>4688</EventID><Channel>Security</Channel><Computer>synthetic-workstation</Computer><TimeCreated SystemTime="2020-01-01T12:00:00Z"/></System><EventData><Data Name="NewProcessName">large.exe</Data><Data Name="CommandLine">large.exe item{n}</Data></EventData></Event>'
        insert_events(db,[normalize(xml,'a'*64,'synthetic.evtx',n)])
    db.commit();db.close()
    provider=ScriptedProvider([])
    scope=authorize(path,[sid],'2020-01-01T00:00:00Z','2020-01-02T00:00:00Z',FAMILIES,provider.provider_name,provider.model_name,{})
    s=Session(scope,provider,lambda _:True);a=Assistant(s)
    try:
        first=a.ask('Search for the process large.exe.')
        result=a.ask('Show me all matching executions of large.exe.')
        assert 0<len(first['observations'])<=4 and 0<len(result['observations'])<=3
        seen=[p['evidence_id'] for p in first['observations']+result['observations']]
        for _ in range(100):
            if not result['more_available']:break
            result=a.ask('/more');seen.extend(p['evidence_id'] for p in result['observations'])
        assert len(seen)==len(set(seen))==40
        assert not result['more_available']
        assert result['search_counts']['total_matches'] is None
        assert s.used['requests']==0 and not s.disclosed
    finally:s.close()

def test_retained_intent_diagnostic_with_local_mock(tmp_path):
    from scripts.diagnose_assistant_intents import run
    from scripts.diagnose_local_provider import MockEndpoint,wire,fixture_tokens,fixture_prompt
    from forensic_assistant.ai.backend import ModelBackend
    calls=[]
    def respond(body):
        data=json.loads(body['messages'][1]['content']);calls.append(data)
        assert 'incident' not in data and not body.get('tools')
        expected=next(expected for q,expected,state in CASES if q==data['question'] and (q!='What happened beforehand?' or (state=='unselected')==(data['selected'] is None)))
        proposal=v2(expected,ids=['C1'] if expected=='corroborate_incident' else [])
        result=wire(reply(json.dumps(proposal)));n=fixture_tokens(fixture_prompt(body))
        result['usage']=dict(prompt_tokens=n,completion_tokens=20,total_tokens=n+20)
        return result
    with MockEndpoint(respond,tokenizer=True) as server:
        result=run(tmp_path,ModelBackend.local_conversation(server.endpoint,'synthetic'))
    assert all(result['checks'].values()),result
    assert len(calls)==len(CASES)==22
    assert (tmp_path/'intent-results.json').exists() and (tmp_path/'intent-requests.json').exists()

def test_preliminary_progress_counts_are_not_zero():
    from io import StringIO
    from forensic_assistant.conversational_ai.progress_display import ProgressDisplay
    stream=StringIO();display=ProgressDisplay(stream)
    display(dict(kind='preliminary_progress',phase='discovery result',preliminary_successful=4,subsequent_successful=2,known_records=3))
    assert 'successful=6' in stream.getvalue() and 'records=3' in stream.getvalue()
    assert display.counts['preliminary']==4 and display.counts['subsequent']==2
