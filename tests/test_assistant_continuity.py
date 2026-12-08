"""6.195 synthetic context, cursor and classification regressions."""
import hashlib,json
import pytest
from test_investigative_progress import session_for
from test_conversational_ai import reply
from test_assistant_mode import intent
from test_assistant_intake import v2
from forensic_assistant.conversational_ai.assistant import Assistant,render
from forensic_assistant.conversational_ai.workspace import events,reconstruct
from forensic_assistant.conversational_ai.service import Paused

def select_second(a):
    first=a.ask('Search for the process reviewer.exe.')
    eid=first['observations'][1]['evidence_id']
    a.ask('Select second',reference=first['display_refs'][eid])
    return eid

def test_actual_wrong_proposal_cascade(tmp_path,monkeypatch):
    captured=[]
    def explanation(messages):
        captured.append(messages);assert 'reviewer.exe document1.txt' in json.dumps(messages)
        return reply('Recorded invocation, effects unknown.')
    s,path,before=session_for(tmp_path,[reply(json.dumps(v2(ids=['C1']))),explanation]);a=Assistant(s)
    try:
        eid=select_second(a)
        assert eid.endswith('Offset:1')
        for kind in ('process_timing','command_line'):
            assert [p['evidence_id'] for p in a.ask('Record question',structured=intent(kind))['observations']]==[eid]
        # Disable only the optional exact shortcut: exercise the REAL wrong model proposal.
        from forensic_assistant.conversational_ai import assistant_routing
        with monkeypatch.context() as patch:
            patch.delitem(assistant_routing.DIRECT,'what launched it')
            before_ops=s.used['operations'];bad=a.ask('What launched it?')
        assert bad['rejection_category']=='unrelated_search_proposal'
        assert s.used['operations']==before_ops and a.context()['selected']==eid
        for kind in ('activity_before','activity_after'):
            result=a.ask('Around',structured=intent(kind))
            assert result['status']!='ambiguous' and a.context()['selected']==eid
        assert a.ask('Explain',structured=intent('interpret_evidence'))['interpretation']
        assert captured and a.context()['selected']==eid
    finally:s.close()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==before and s.worker.process.poll() is not None
    assert reconstruct(s.journal.path,tmp_path/'r1')==reconstruct(s.journal.path,tmp_path/'r2')

def test_pagination_history_and_focus(tmp_path):
    s,path,before=session_for(tmp_path,[]);a=Assistant(s)
    try:
        eid=select_second(a);initial=a.context()['evidence_ids'];ids=list(initial);aliases={e:s.workspace.display_reference(e) for e in ids}
        offsets=[]
        for _ in range(5):
            answer=a.ask('/more')
            ids.extend(p['evidence_id'] for p in answer['observations'])
            assert a.context()['selected']==eid
            assert answer['search_counts']['total_matches'] is None if 'search_counts' in answer else True
            if not answer['more_available']:break
        assert len(ids)==len(set(ids))==8
        assert all(s.workspace.display_reference(e)==alias for e,alias in aliases.items())
        used=s.used['operations'];assert a.ask('/more')['status']=='continuation_exhausted';assert s.used['operations']==used
        a.ask('Search for the process absent-fixture-6195.exe.')
        assert a.context()['selected'] is None
        summary=a.ask('Summarize our findings')
        assert {i['value'] for h in summary['search_history'] for i in h['indicators']}=={'reviewer.exe','absent-fixture-6195.exe'}
        assert summary['original_indicators'][0]['value']=='reviewer.exe' and summary['observations']
        assert s.used['requests']==0
    finally:s.close()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==before
    searches=[e['data']['arguments'] for e in events(s.journal.path) if e['kind']=='tool_attempt' and e['data']['name']=='search_evidence']
    assert [x.get('offset',0) for x in searches if 'process_exact' in x]==[0,3,6,0]
    assert any('evtx_text' in x for x in searches)  # Separate text search, never an implicit process-filter expansion.

def test_independent_original_cursor_and_no_context_loss(tmp_path):
    s,_,_=session_for(tmp_path,[reply('invalid')]);a=Assistant(s)
    try:
        eid=select_second(a);assert not a.context()['inspection_offsets']
        a.ask('What launched it?');assert a.context()['selected']==eid
        for q in ('Did this process connect to the Internet?','Did it create any files?','Is there evidence of persistence?','What should I investigate next?'):
            used=s.used['operations'];answer=a.ask(q);assert s.used['operations']==used and a.context()['selected']==eid
            assert answer['service']!='corroborate_incident'
        a.ask('Unrecognized prose');assert a.context()['selected']==eid
        first=a.ask('/original',structured=intent('inspect_original'))
        cursor=a.context()['inspection_offsets'][eid]
        a.ask('What command line was recorded?');assert a.context()['inspection_offsets'][eid]==cursor
        again=a.ask('Show me the original evidence.');assert again['observations']==first['observations']
        for _ in range(20):
            page=a.ask('/original next',structured=intent('inspect_original'))
            if page['status']=='original_exhausted':break
        assert page['status']=='original_exhausted' and a.context()['inspection_offsets'][eid] is None
        assert a.ask('/original next',structured=intent('inspect_original'))['status']=='original_exhausted'
    finally:s.close()

def test_continuation_cancellation_and_readview(tmp_path,monkeypatch):
    s,_,_=session_for(tmp_path,[]);a=Assistant(s)
    try:
        eid=select_second(a);old=a.context()['search_cursors']
        def cancel(*args,**kwargs):raise KeyboardInterrupt()
        monkeypatch.setattr(s.worker,'call',cancel)
        with pytest.raises(Paused,match='ANALYST_CANCELLED'):a.ask('/more')
        assert a.context()['selected']==eid and a.context()['search_cursors']==old
    finally:
        monkeypatch.undo();s.close()

def test_classification_only_reports_semantic_failure(tmp_path):
    from scripts.diagnose_assistant_intents import evaluate
    s,_,_=session_for(tmp_path,[reply(json.dumps(v2(ids=['C1']))),reply(json.dumps(v2('unsupported_network')))]);a=Assistant(s)
    try:
        select_second(a);before=s.used['operations']
        result=evaluate(s,a.context(),'What launched it?','parent_process')
        assert result['classification']=='incorrect_intent' and result['validated_intent']['intent']=='corroborate_incident'
        assert evaluate(s,a.context(),'Did this process connect to the Internet?','unsupported_network')['classification']=='correct_unsupported'
        assert s.used['operations']==before and s.used['requests']==2
    finally:s.close()
