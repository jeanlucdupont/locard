"""Question-bound file acquisition using existing scoped services, not a tool loop."""
import json
import ntpath
import re
from .assistant_intake import extract,IntakeError
from .assistant_io import operation


def related(session,eid,script=False):
    """Only intact original values: never mine model prose for search authority."""
    if not eid:return []
    session.workspace.bound(session.scope,session.view)
    rows=session.workspace.db.execute('SELECT pointer,value FROM retained_values WHERE eid=? ORDER BY pointer,value',(eid,))
    found={}
    for row in rows:
        if row['pointer'].startswith(('/source/','/source_locations/','/context/','/warnings/')) or row['pointer'] in ('/source_file','/event_data_json'):continue
        value=json.loads(row['value'])
        if not isinstance(value,str):continue
        # Read technical tokens, never execute/evaluate shell syntax.
        tokens=[(value,'')] if re.fullmatch(r'(?i)(?:[a-z]:[\\/]|\\\\)[^"\r\n<>|]*\.(?:ps1|vbs|vbe|js|jse|bat|cmd|wsf|wsc|py|zip|dll|exe|txt|pdf|docx?)',value) else re.findall(r'"([^"\r\n]+)"|([^\s"\r\n]+)',value)
        for quoted,bare in tokens:
            token=(quoted or bare).strip("'(),;")
            if not re.search(r'(?i)\.(ps1|vbs|vbe|js|jse|bat|cmd|wsf|wsc|py|zip|dll|exe|txt|pdf|docx?)$',token):continue
            if script and not re.search(r'(?i)\.(ps1|vbs|vbe|js|jse|bat|cmd|wsf|wsc|py)$',token):continue
            kind='path' if ntpath.dirname(token) else 'filename'
            key=token.replace('/','\\').casefold()
            found.setdefault(key,dict(type=kind,value=token,evidence_id=eid,field=row['pointer'],resolution='retained_original'))
    # A basename repeated inside the same command is not a second entity when
    # exactly one intact full path with that basename was supplied.
    values=list(found.values())
    return [v for v in values if v['type']=='path' or sum(ntpath.basename(x['value']).casefold()==v['value'].casefold() and x['type']=='path' for x in values)!=1][:9]


def plan(session,question,context,*,force=False):
    from .assistant_routing import DIRECT
    if not force and question.strip().casefold().rstrip('.?!') in DIRECT:return None
    text=question.casefold();fresh=extract(question)['items']
    explicit=[family for family,pattern in [('mft',r'\b(filesystem|file.system|mft)\b'),('browser',r'\b(browser|downloads?|downloaded)\b'),('prefetch',r'\bprefetch\b'),('registry',r'\bregistry\b'),('evtx',r'\bevtx\b'),('defender',r'\bdefender\b')] if re.search(pattern,text)]
    constraint=explicit[0] if len(explicit)==1 else None
    causal=bool(re.search(r'\b(caused|created by|which process|did .* (?:create|write))\b',text))
    objective='creation' if re.search(r'\b(creat(?:ed|ion)|exist(?:ed|ence|s)?)\b',text) else 'modification' if re.search(r'\b(modified|modification)\b',text) else 'download' if constraint=='browser' else 'records'
    literal=bool(re.match(r'\s*(?:please )?(?:find|search|show|list|retrieve)\b',text))
    file_word=bool(re.search(r'\b(file|files|script|filesystem|metadata)\b',text))
    if not force and re.search(r'\b(executions?|process)\b',text) and not file_word and constraint!='mft':return None
    if not force and not (constraint in ('mft','browser') or file_word or any(c['type']=='filename' or c['type']=='path' and literal for c in fresh)) :return None
    if not force and not (literal or objective!='records' or re.match(r'\s*(?:does|is|was|when|what|can)\b',text)):return None
    if len(explicit)>1:raise IntakeError('ambiguous_candidate','Choose one explicit artifact family for this targeted request; no constraint was discarded.')
    if re.search(r'\b(outside|tomorrow|yesterday|except|excluding)\b',text):raise IntakeError('authorization_limitation','Clarify the requested exclusions or time constraint; no substitute search was performed.')
    if causal:return dict(unsupported=True,objective='causal_file_attribution',subjects=[],constraint=constraint)
    if any(c['type'] in ('ambiguous_path','timestamp') for c in fresh):raise IntakeError('ambiguous_candidate','Quote full paths containing spaces; explicit time changes require clarification within authorization.')
    subjects=[dict(type=c['type'],value=c['value'],resolution='current_question') for c in fresh if c['type'] in ('filename','path','executable')]
    if fresh and not subjects:return None
    origin=context.get('selected')
    if not subjects:subjects=related(session,origin,script=force or 'script' in text)
    if not subjects and origin:
        # One bounded deepening of the selected original, not autonomous search.
        page=operation(session,'preliminary_original',dict(evidence_id=origin,limit=40))
        if not page.get('operation_failed'):subjects=related(session,origin,script=force or 'script' in text)
    if not subjects:return dict(unresolved=True,objective=objective,subjects=[],constraint=constraint)
    if len(subjects)!=1:return dict(unresolved=True,objective=objective,subjects=subjects, constraint=constraint)
    subject=subjects[0]
    if not constraint and (objective in ('creation','modification') or re.search(r'\bfiles (?:named|called)\b',text) or force):constraint='mft'
    families=[constraint] if constraint else list(session.scope['families'])
    if any(f not in session.scope['families'] for f in families):raise IntakeError('authorization_limitation','Requested artifact family is outside approval; no substitute search was performed.')
    return dict(contract='assistant-file-question-v1',objective=objective,subject=subject,subjects=subjects,constraint=constraint,
        families=families,interpret=not literal and objective!='creation',origin_eid=subject.get('evidence_id'),
        scope={k:session.scope[k] for k in ('source_ids','start','end','families','temporal_policy')},coverage='bounded listing with continuation',new_search=True)


def indicators(p):
    subject=p['subject'];items=[]
    for family in p['families']:
        field='path' if subject['type']=='path' else 'evtx_text' if family=='evtx' else 'defender_text' if family=='defender' else 'object_basename'
        items.append(dict(artifact=family,type=field,value=subject['value'],provenance='Question-bound '+subject['resolution']))
    return items


def execute(assistant,p,context,question):
    s=assistant.session
    if p.get('unsupported'):return assistant.result('file_evidence','unsupported_capability',answer_text='Process-to-file causal attribution is not implemented. A path match or nearby timestamp cannot establish which process created the file.')
    if p.get('unresolved'):
        return assistant.result('file_evidence','clarification_required',answer_text='Which file do you mean? Supply one exact filename or quoted path.',subject_choices=p['subjects'],limitations=['Multiple or missing original file entities; none was selected arbitrarily.'])
    from .preliminary import prepare,intake
    from .assistant_search import begin
    items=indicators(p)
    s.event('assistant_acquisition_plan',p)
    brief=prepare(s,intake(question,dict(mode='directed',indicators=items),s.scope),listing=True)
    pages=brief['original_pages'];context['entities']=items;context['selected']=None;context['explicit_selected']=None;context['evidence_ids']=[];context['inspection_offsets']={}
    begin(s,context,brief)
    historical=[];derived=[]
    if p.get('origin_eid'):
        old=operation(s,'preliminary_original',dict(evidence_id=p['origin_eid'],limit=40))
        if old.get('evidence_id') and old['evidence_id'] not in {v['evidence_id'] for v in pages}:historical=[old]
        from .assistant_collaboration import elapsed
        for page in pages:
            if page['artifact']!='mft':continue
            for field in page['fields']:
                if 'creat' not in str(field.get('timestamp_meaning','')).casefold():continue
                try:derived.append(elapsed([page,old],[field['field'],'/timestamp_utc']))
                except ValueError:pass
    failed=any(v.get('status')=='failed' for v in brief['searches'])
    status='search_failed' if failed else 'recorded_observations' if pages else 'matching_evidence_not_found'
    if any(v.get('failure_code')=='TOOL_REJECTED' for v in brief['searches']):status='search_rejected'
    if not brief['searches']:status='search_not_performed'
    result=assistant.result('file_evidence',status,observations=pages,historical_observations=historical,derived=derived,
        acquisition=p,coverage=brief['searches'],availability=brief['availability'],selection=brief['selection'],indicators=items,
        search_counts=dict(displayed=len(pages),total_matches=None),historical_included=len(historical),
        answer_text='Retained file observations and their recorded timestamp meanings:' if pages else 'No new file observations returned. Review search status and coverage; this does not establish historical absence.',
        limitations=['Basename matches are candidates, not unique file identity. Matching paths do not prove unchanged contents or process causation.']+brief['limitations'])
    if p['interpret'] and pages:
        from .assistant_collaboration import explain
        result.update(explain(s,question,pages+historical,brief['searches'],context,derived=derived,search_summary={'availability':brief['availability'],'status':status}))
    return result
