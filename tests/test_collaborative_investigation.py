"""6.200 production assistant acceptance; synthetic originals, never a live provider."""
import copy
import json
from decimal import Decimal
import pytest
from forensic_assistant.conversational_ai.assistant_collaboration import pack,unpack,elapsed,context_items,action,PREFIX
from forensic_assistant.conversational_ai.assistant import Assistant
from forensic_assistant.conversational_ai.workspace import events,reconstruct
from test_investigative_progress import session_for
from test_assistant_mode import intent,initial
from test_conversational_ai import reply


def page(value,meaning='Recorded time',**flags):
    return dict(evidence_id='synthetic',source_ids=['source-a'],provenance={'source_file':'synthetic'},fields=[dict(field='/clock',value=value,timestamp_meaning=meaning,truncated=False,redacted=False,**flags)])


def test_complete_collaborative_scenario(tmp_path,monkeypatch):
    from scripts.diagnose_collaborative import run
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path))
    result=run(tmp_path)
    assert all(result['checks'].values())
    assert max(t['requests'] for t in result['turns'])<=2
    assert all('question' not in t and 'statement' not in t for t in result['turns'])


def test_lossless_columns_and_size():
    p=page('2024-01-01T00:00:00.123456789Z');p['fields']*=20
    p['fields']+=[dict(field='/bool',value=True),dict(field='/integer',value=1),dict(field='/float',value=1.0),dict(field='/unicode',value='résumé 🌐',truncated=True,redacted=False),dict(field='/null',value=None),dict(field='/missing')]
    packet=dict(contract='assistant-evidence-v1',read_view_id='view',scope={},original_pages=[p])
    assert json.dumps(unpack(pack(packet)),sort_keys=True)==json.dumps(packet,sort_keys=True)
    assert len(json.dumps(pack(packet)).encode())<len(json.dumps(packet).encode())


def test_exact_nanosecond_calculation_and_semantics():
    a=page('2024-01-01T01:00:00.000000001+01:00','Filesystem metadata')
    b=page('2024-01-01T00:00:17.000000003Z','Security event')
    v=elapsed([a,b]);assert Decimal(v['seconds'])==Decimal('17.000000002')
    assert v['supports'][0]['timestamp_meaning']=='Filesystem metadata'
    assert v['supports'][0]['source_context']['source_ids']==['source-a']
    assert 'causality' in v['limitation'] and v['basis']=='deterministic_derived'
    assert Decimal(elapsed([b,a])['seconds'])==-Decimal('17.000000002')


@pytest.mark.parametrize('change',[{'truncated':True},{'redacted':True},{'value':'2024-01-01T00:00:00'},{'value':'not a timestamp'}])
def test_unsafe_time_is_not_calculated(change):
    a=page('2024-01-01T00:00:00Z');a['fields'][0].update(change)
    with pytest.raises(ValueError):elapsed([a,page('2024-01-01T00:00:01Z')])


def test_multiple_clocks_require_selection_but_duplicate_clock_labels_preserved():
    a=page('2024-01-01T00:00:00Z');a['fields'].append(dict(a['fields'][0],field='/second',timestamp_meaning='Other meaning'))
    v=elapsed([a,page('2024-01-01T00:00:01Z')]);assert len(v['supports'][0]['equivalent_clock_fields'])==2
    a['fields'][1]['value']='2024-01-01T00:00:05Z'
    with pytest.raises(ValueError,match='ambiguous'):elapsed([a,page('2024-01-01T00:00:01Z')])
    assert Decimal(elapsed([a,page('2024-01-01T00:00:01Z')],['/second','/clock'])['seconds'])==-4


def test_context_does_not_dispatch_and_corrects_append_only(tmp_path):
    s,_,_=session_for(tmp_path,[]);a=Assistant(s)
    try:
        initial(a);eid=a.context()['evidence_ids'][0];a.ask('Select',reference=s.workspace.display_reference(eid))
        before=dict(s.used);scope=copy.deepcopy(s.scope)
        one=a.ask('/context This application is approved.');old=one['analyst_context_entry']['id']
        two=a.ask('/context replace '+old+' Correction: approval has expired.')
        assert s.used['operations']==before['operations'] and s.used['requests']==before['requests']
        assert s.scope==scope and a.context()['selected']==eid
        items=context_items(s.workspace,eid)['items'];assert len(items)==1 and items[0]['supersedes']==old
        assert items[0]['authority']=='Analyst assertion, not forensic observation'
        assert s.workspace.db.execute('SELECT text,status FROM notes WHERE id=?',(old,)).fetchone()['status']=='superseded'
        bad=a.ask('/context replace V999 forged correction');assert bad['service']=='clarification'
        assert two['analyst_context_entry']['subject']==eid
    finally:s.close()
    assert reconstruct(s.journal.path,tmp_path/'one')==reconstruct(s.journal.path,tmp_path/'two')


def test_compact_exposure_matches_original_and_forgery_not_recognized(tmp_path):
    from forensic_assistant.conversational_ai.assistant_io import evidence_message
    from forensic_assistant.conversational_ai.service import encoded
    s,_,_=session_for(tmp_path,[]);a=Assistant(s)
    try:
        pages=initial(a)['observations']
        m=evidence_message(s,pages,compact=True);p=s.workspace.prepared_briefing(m['content']);assert p['original_pages']==pages
        assert s.workspace.db.execute('SELECT COUNT(*) FROM field_exposures').fetchone()[0]==0
        altered=json.loads(m['content'][len(PREFIX):]);altered['pages'][0]['metadata']['evidence_id']='forged'
        assert s.workspace.prepared_briefing(PREFIX+encoded(altered)) is None
        s.event('provider_attempt',dict(messages=[m],tools=[],phase='synthetic_no_dispatch'))
        assert s.workspace.db.execute('SELECT COUNT(*) FROM field_exposures').fetchone()[0]==sum(len(p['fields']) for p in pages)
        # Different view and scope never become a recognized prepared disclosure.
        for key in ('read_view_id','scope'):
            forged=copy.deepcopy(altered);forged['header'][key]='forged'
            assert s.workspace.prepared_briefing(PREFIX+encoded(forged)) is None
    finally:s.close()


def test_action_binding_stability():
    scope=dict(source_ids=['s'],start='a',end='b',families=['evtx'],temporal_policy='record')
    context=dict(selected='EVIDENCE',search_id='search1')
    first=action('command_line','Read command',context,scope)
    assert first==action('command_line','Read command',context,scope)
    assert first['id']!=action('command_line','Read command',dict(context,selected='OTHER'),scope)['id']
    assert first['scope']==scope and first['evidence_id']=='EVIDENCE'


def test_natural_context_statement_not_candidate_search(tmp_path):
    from test_assistant_intake import v2
    s,_,_=session_for(tmp_path,[reply(json.dumps(v2('analyst_context')))])
    try:
        a=Assistant(s);initial(a);n=s.used['operations']
        result=a.ask('This reviewer.exe belongs to our endpoint protection software.')
        assert result['status']=='recorded_assertion' and s.used['operations']==n
        assert s.used['requests']==1 and result['analyst_context_entry']['author']=='investigator'
    finally:s.close()


def test_interpretation_receives_no_whole_memory_or_tools(tmp_path):
    seen=[]
    def answer(messages):
        seen.append(messages)
        assert 'HISTORICAL INVESTIGATIVE STATE' not in json.dumps(messages)
        assert any(m['content'].startswith(PREFIX) for m in messages)
        return reply(json.dumps(dict(contract='assistant-explanation-v1',answer='Recorded command; effects remain unresolved.',status='partially_answered',context_question='Was this expected?')))
    s,_,_=session_for(tmp_path,[answer]);a=Assistant(s)
    try:
        initial(a);eid=a.context()['evidence_ids'][0]
        value=a.ask('Explain',structured=intent('interpret_evidence',eid=eid))
        assert value['context_question']=='Was this expected?' and value['question_completeness']['authority']=='Unverified model assessment'
        assert len(seen)==1 and not s.closed
        assert a.ask('Summarize our findings')['pending_context_question']=='Was this expected?'
        a.ask('/context It was expected maintenance.')
        assert a.ask('Summarize our findings')['pending_context_question'] is None
    finally:s.close()


def test_provider_failure_preserves_original_result(tmp_path):
    from forensic_assistant.ai.provider_diagnostics import ProviderFailure
    def fail(_):raise ProviderFailure('timeout','provider_request')
    s,_,_=session_for(tmp_path,[fail]);a=Assistant(s)
    try:
        first=initial(a)
        value=a.ask('Explain',structured=intent('interpret_evidence',eid=first['observations'][0]['evidence_id']))
        assert value['observations'] and value['interpretation'] is None
        assert value['interpretation_failure']=='timeout' and s.used['requests']==1
        assert s.workspace.db.execute('SELECT COUNT(*) FROM assistant_findings').fetchone()[0]>0
        assert not s.closed
    finally:s.close()


def test_filename_discovery_explicit_across_families(tmp_path,monkeypatch):
    from scripts.diagnose_collaborative import fixture
    from forensic_assistant.conversational_ai.contracts import authorize,FAMILIES
    from forensic_assistant.conversational_ai.service import Session
    from forensic_assistant.conversational_ai.provider import ScriptedProvider
    from forensic_assistant.conversational_ai.assistant_intake import extract,mapped
    monkeypatch.setenv('LOCALAPPDATA',str(tmp_path));path,sid,ids=fixture(tmp_path)
    scope=authorize(path,[sid],'2024-06-01T00:00:00Z','2024-06-02T00:00:00Z',FAMILIES,'openai','scripted')
    assert extract('Could parcel.zip be relevant?')['items'][0]['type']=='filename'
    assert mapped(extract('parcel.zip')['items'][0],scope)['type']=='object_basename'
    s=Session(scope,ScriptedProvider([]),lambda _:True);a=Assistant(s)
    try:
        # Explicit basename filter does not widen process/path filter semantics.
        i=intent();i['entities']=[dict(artifact='mft',type='object_basename',value='parcel.exe',provenance='Synthetic analyst literal')]
        expected={ids[0],ids[4],ids[5],ids[6]}
        # Ranked structured intake and systematic natural-language listing both
        # retain their bounded first pages; completeness is an all-pages invariant.
        for structured in (True,False):
            answer=a.ask('parcel.exe',structured=i) if structured else a.ask('Search for the file parcel.exe')
            assert answer['selection']['mode']==('ranked' if structured else 'listing')
            collected=[]
            for _ in range(12):
                collected.extend(answer['observations'])
                if not answer.get('more_available'):break
                answer=a.ask('/more')
            else:pytest.fail('Cross-family continuation did not terminate')
            returned=[p['evidence_id'] for p in collected]
            assert len(returned)==len(set(returned))
            assert set(returned)==expected
            assert {'browser','mft','evtx'}=={p['artifact'] for p in collected}
            browser=next(p for p in collected if p['evidence_id']==ids[5])
            assert any(b['role']=='download_target' and b['original_available'] for b in browser['match_basis'])
            assert any(f['value']==r'C:\Lab\parcel.exe' for f in browser['fields'])
        assert s.used['requests']==0
        calls=[e['data']['arguments'] for e in events(s.journal.path) if e['kind']=='tool_attempt' and e['data']['name']=='search_evidence']
        assert calls and all(c.get('evtx_text' if c['artifact']=='evtx' else 'object_basename')=='parcel.exe' for c in calls)
        assert not any(e['kind']=='tool_failure' for e in events(s.journal.path))
    finally:s.close()


@pytest.mark.parametrize('change',[lambda p:p.update(contract='forged'),lambda p:p['pages'][0].update(columns=[{}]),lambda p:p['pages'][0].update(rows=[[]]),lambda p:p['pages'][0]['metadata'].update(fields=[{'value':'injected'}])])
def test_malformed_compaction_rejected(change):
    packet=pack(dict(contract='assistant-evidence-v1',original_pages=[page('2024-01-01T00:00:00Z')]))
    change(packet)
    with pytest.raises(ValueError):unpack(packet)
