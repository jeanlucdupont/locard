"""Literal routing and investigator presentation; synthetic evidence only."""
import json,hashlib
import pytest
from test_assistant_mode import intent,initial
from test_investigative_progress import session_for
from test_conversational_ai import reply
from forensic_assistant.conversational_ai.assistant import Assistant,render
from forensic_assistant.conversational_ai.assistant_intake import extract,mapped,direct,IntakeError
from forensic_assistant.conversational_ai.workspace import reconstruct,events

def v2(kind='corroborate_incident',ids=None,ref=None):return dict(contract='assistant-intent-v2',intent=kind,candidate_ids=ids or [],evidence_ref=ref,clarification=None)

@pytest.mark.parametrize('text',['We suspect sample.exe activity. What retained evidence matches?','Search for the process sample.exe.'])
def test_executable_shapes(text):
    c=extract(text)['items'];assert len(c)==1 and c[0]['value']=='sample.exe'
    assert text[c[0]['start']:c[0]['end']]=='sample.exe'

def test_literals_and_spans():
    text=r'''"C:\Program Files\Tool\App.exe" 192.0.2.10 2001:db8::1 https://example.org/path HKLM\Software\Example
2026-11-28T10:11:12Z example.org '''+'a'*64
    items=extract(text)['items']
    assert {c['type'] for c in items}>={'path','ip','url','registry','timestamp','domain_or_hostname','hash'}
    assert all(text[c['start']:c['end']]==c['value'] for c in items)
    assert items[0]['value']==r'C:\Program Files\Tool\App.exe'
    assert not any(c['value']=='App.exe' for c in items)

def test_no_partial_or_duplicate_literals():
    items=extract('sample.exe sample.exe other.exe 999.2.3.4 1.2.3.4.5 12345 report.txt example.com')['items']
    assert [c['value'] for c in items].count('sample.exe')==1
    assert not any(c['type']=='ip' for c in items)
    assert next(c for c in items if c['value']=='example.com')['type']=='domain_or_hostname'
    assert not direct('Did sample.exe run?',extract('Did sample.exe run?')['items'])
    assert extract(' '.join(f'a{i}.exe' for i in range(30)))['omitted']==14

def test_quoted_and_ambiguous_paths():
    assert extract(r'"C:\With Spaces\app.exe"')['items'][0]['type']=='path'
    assert extract(r'C:\With Spaces\app.exe')['items'][0]['type']=='ambiguous_path'

def test_full_path_requires_service_disambiguation(tmp_path):
    s,_,_=session_for(tmp_path,[])
    try:
        candidate=extract(r'"C:\With Spaces\app.exe"')['items'][0]
        with pytest.raises(IntakeError) as caught:
            mapped(candidate,s.scope,'corroborate_incident')
        assert caught.value.category=='ambiguous_candidate'
        selected=mapped(candidate,s.scope,'process_timing')
        assert selected['artifact']=='evtx' and selected['type']=='process'
        assert selected['value']==candidate['value']
        assert s.used['operations']==0 and s.used['requests']==0
    finally:s.close()

def test_broad_empty_model_selection_and_direct(tmp_path):
    captured=[]
    def classify(messages):
        data=json.loads(messages[1]['content']);captured.append(data)
        assert data['candidates'][0]['value']=='reviewer.exe'
        return reply(json.dumps(v2()))
    s,path,before=session_for(tmp_path,[classify,reply('Recorded matches, effects unconfirmed.')]);a=Assistant(s)
    try:
        first=a.ask('We suspect reviewer.exe activity during the approved synthetic window. What retained evidence matches?')
        assert first['status']=='matching_indicator_found' and first['observations']
        direct_answer=a.ask('Search for the process reviewer.exe.')
        assert direct_answer['observations'] and s.used['requests']==2
        assert not a.context()['selected']  # Several matches: no first-record auto selection.
        assert 'reviewer.exe' in render(direct_answer) and 'EVTX:aaaa' not in render(direct_answer)
    finally:s.close()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==before
    assert any(e['kind']=='assistant_intent' and e['data']['origin']=='direct_literal_request' for e in events(s.journal.path))

@pytest.mark.parametrize('proposal,question,category',[
    ('not json','sample.exe','invalid_syntax'),
    (v2(ids=['C99']),'sample.exe','invalid_candidate_reference'),
    (v2('shell'),'sample.exe','unsupported_intent'),
    (v2(),'a.exe b.exe','ambiguous_candidate'),
    (v2(),'a'*64,'unsupported_mapping'),
    (v2(),'2026-11-28T12:00:00Z','authorization_limitation')])
def test_specific_rejections(tmp_path,proposal,question,category):
    s,_,_=session_for(tmp_path,[reply(proposal if isinstance(proposal,str) else json.dumps(proposal))])
    try:
        answer=Assistant(s).ask(question)
        assert answer['rejection_category']==category and s.used['operations']==0
    finally:s.close()

def test_aliases_summary_beyond_six_and_original(tmp_path):
    s,_,_=session_for(tmp_path,[]);a=Assistant(s)
    try:
        first=a.ask('Search for the process reviewer.exe.');eid=first['observations'][0]['evidence_id'];alias=first['display_refs'][eid]
        chosen=a.ask('select',reference=alias)
        assert chosen['selected_ref']==alias
        technical=render(chosen,technical=True)
        assert eid in technical and 'null' in technical and 'field' in technical
        assert 'None' not in render(chosen) and eid not in render(chosen)
        for _ in range(9):a.ask('Times',structured=intent('process_timing'))
        summary=a.ask('Summary',structured=intent('summary'))
        assert 'answers' not in summary and any(f['field']=='/command_line' for p in summary['observations'] for f in p['fields'])
        pairs=[(p['evidence_id'],f['field'],json.dumps(f,sort_keys=True)) for p in summary['observations'] for f in p['fields']]
        assert len(pairs)==len(set(pairs))
        assert s.workspace.resolve_reference(alias)==eid
        assert a.ask('select',reference='E99999')['rejection_category']=='invalid_evidence_reference'
    finally:s.close()
    assert reconstruct(s.journal.path,tmp_path/'r1')==reconstruct(s.journal.path,tmp_path/'r2')

def test_concise_consent_and_exploration_status(tmp_path):
    from forensic_assistant.conversational_ai.cli import assistant_authorization_text
    s,_,_=session_for(tmp_path,[])
    try:
        text=assistant_authorization_text(s.scope)
        assert all(x in text for x in ('read-only','Sources:','Approved window:','externally','out-of-window','Ctrl+C','details'))
        answer=Assistant(s).ask('Explore',structured=intent('exploratory'))
        assert answer['status']=='evidence_discovered' and 'corroborated' not in render(answer).lower()
    finally:s.close()


def test_rejected_classification_does_not_forget_candidate(tmp_path):
    s,_,_=session_for(tmp_path,[reply('invalid'),reply(json.dumps(v2())),reply('Recorded matches; effects unconfirmed.')]);a=Assistant(s)
    try:
        assert a.ask('Suspected reviewer.exe activity')['rejection_category']=='invalid_syntax'
        assert a.context()['candidate_context'][0]['value']=='reviewer.exe'
        answer=a.ask('Find retained evidence for that candidate')
        assert answer['observations'] and answer['status']=='matching_indicator_found'
    finally:s.close()
