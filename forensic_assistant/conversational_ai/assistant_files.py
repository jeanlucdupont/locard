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
    if not force and not complete_request(question):return None
    text=question;fresh=extract(question)['items']
    for candidate in sorted(fresh,key=lambda c:c['start'],reverse=True):text=text[:candidate['start']]+' ENTITY '+text[candidate['end']:]
    text=text.casefold()
    explicit=[family for family,pattern in [('mft',r'\b(filesystem|file.system|mft)\b'),('browser',r'\b(browser|downloads?|downloaded)\b'),('prefetch',r'\bprefetch\b'),('registry',r'\bregistry\b'),('evtx',r'\bevtx\b'),('defender',r'\bdefender\b')] if re.search(pattern,text)]
    constraint=explicit[0] if len(explicit)==1 else None
    causal=bool(re.search(r'\b(caused|created by|which process|did .* (?:create|write))\b',text))
    objective='creation' if re.search(r'\b(creat(?:ed|ion)|exist(?:ed|ence|s)?)\b',text) else 'modification' if re.search(r'\b(modified|modification)\b',text) else 'download' if constraint=='browser' else 'records'
    literal=bool(re.match(r'\s*(?:please )?(?:find|search|show|list|retrieve)\b',text))
    file_word=bool(re.search(r'\b(file|files|script|filesystem|metadata)\b',text))
    if not force and re.search(r'\b(executions?|process)\b',text) and not file_word and constraint!='mft':return None
    if not force and not (constraint in ('mft','browser') or file_word or any(c['type']=='filename' or c['type']=='path' and literal for c in fresh)) :return None
    if not force and not literal and not re.match(r'\s*(?:when|does|is|was|which process)\b',text):return None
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
        exact_only=bool(re.search(r'\bexact(?:ly)?(?:[- ]path)?(?:[- ]match)?[- ]only\b|\bonly (?:the )?exact\b',text)),families=families,interpret=not literal and objective!='creation',origin_eid=subject.get('evidence_id'),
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
    stages=[dict(method='normalized_path' if p['subject']['type']=='path' else 'basename',searches=brief['searches'])]
    method=stages[0]['method']
    from forensic_assistant.artifacts.paths import normalize_path
    requested=normalize_path(p['subject']['value'])
    def empty_complete(b):
        return (b['selection']['candidates']==0 and bool(b['searches']) and
                all(v['status']=='completed_page' and v.get('content_search',{}).get('complete') is not False and not any(v.get('coverage',{}).get(k) is False for k in ('complete','counts_complete','analysis_complete')) for v in b['searches']))
    # Only the already-approved MFT objective can acquire qualified alternatives.
    # An incomplete, rejected or failed exact search never becomes an empty search.
    if p['families']==['mft'] and p['subject']['type']=='path' and not p.get('exact_only') and requested['normalized']:
        alternatives=[]
        if re.match(r'^[a-z]:\\',requested['normalized']):alternatives.append(('volume_relative','path',requested['normalized'][2:]))
        alternatives.append(('basename_candidate','object_basename',requested['basename']))
        for candidate_method,field,value in alternatives:
            if not empty_complete(brief):break
            items=[dict(artifact='mft',type=field,value=value,provenance='Qualified alternative to original requested path')]
            brief=prepare(s,intake(question,dict(mode='directed',indicators=items),s.scope),listing=True)
            method=candidate_method;stages.append(dict(method=method,searches=brief['searches']))
    context['file_correspondence']=dict(requested_path=p['subject']['value'],method=method) if p['families']==['mft'] and p['subject']['type']=='path' else None
    pages=brief['original_pages'];context['entities']=items;context['selected']=None;context['explicit_selected']=None;context['evidence_ids']=[];context['inspection_offsets']={}
    correspondence=context.get('file_correspondence')
    begin(s,context,brief)
    context['file_correspondence']=correspondence
    assessments=assess_paths(pages,context.get('file_correspondence'))
    historical=[];derived=[]
    comparison_eid=p.get('origin_eid')
    if comparison_eid in {v['evidence_id'] for v in pages}:comparison_eid=context.get('historical_event')
    if comparison_eid and any(v['evidence_id']!=comparison_eid for v in pages):
        old=operation(s,'preliminary_original',dict(evidence_id=comparison_eid,limit=40))
        if old.get('evidence_id') and old['evidence_id'] not in {v['evidence_id'] for v in pages}:historical=[old]
        from .assistant_collaboration import elapsed
        for page in pages:
            if page['artifact']!='mft' or page['evidence_id']==comparison_eid:continue
            match=next((v for v in assessments if v['evidence_id']==page['evidence_id']),None)
            if match and not match['suitable_for_qualified_chronology']:continue
            for field in page['fields']:
                if 'creat' not in str(field.get('timestamp_meaning','')).casefold():continue
                try:derived.append(elapsed([page,old],[field['field'],'/timestamp_utc']))
                except ValueError:pass
    failed=any(v.get('status')=='failed' for v in brief['searches'])
    status='search_failed' if failed else 'recorded_observations' if pages else 'matching_evidence_not_found'
    if any(v.get('failure_code')=='TOOL_REJECTED' for v in brief['searches']):status='search_rejected'
    if not brief['searches']:status='search_not_performed'
    result=assistant.result('file_evidence',status,observations=pages,historical_observations=historical,derived=derived,
        path_correspondence=assessments,retrieval_stages=stages,acquisition=p,coverage=[v for stage in stages for v in stage['searches']],availability=brief['availability'],selection=brief['selection'],indicators=items,
        search_counts=dict(displayed=len(pages),total_matches=None),historical_included=len(historical),
        answer_text='Retained file observations and their recorded timestamp meanings:' if pages else 'No new file observations returned. Review search status and coverage; this does not establish historical absence.',
        limitations=['Basename matches are candidates, not unique file identity. Matching paths do not prove unchanged contents or process causation.']+brief['limitations'])
    if comparison_eid and historical:context['historical_event']=comparison_eid
    context['investigative_objective']=dict(objective=p['objective'],subject=p['subject'],anchor_meaning='creation' if p['objective']=='creation' else 'modification' if p['objective']=='modification' else 'recorded')
    if assessments and method in ('volume_relative','basename_candidate') and pages:
        result['answer_text']='Qualified filesystem candidates; path correspondence is not unique file identity:'
    if assessments:
        result['limitations'].append('Path correspondence is qualified, not unique file identity; multiple records require analyst disambiguation. Chronology does not prove unchanged contents, execution or causation.')
    if p['interpret'] and pages and not context.get('file_correspondence'):
        from .assistant_collaboration import explain
        result.update(explain(s,question,pages+historical,brief['searches'],context,derived=derived,search_summary={'availability':brief['availability'],'status':status}))
    return result


def assess_paths(pages,selection):
    """Compare only intact disclosed originals; never expand aliases or infer volume identity."""
    if not selection:return []
    from forensic_assistant.artifacts.paths import normalize_path
    wanted=normalize_path(selection['requested_path']);rows=[]
    for page in pages:
        if page['artifact']!='mft':continue
        fields=page['fields'];paths=[]
        volume=next((f['value'] for f in fields if f['field']=='/context/volume_root' and not f.get('truncated') and not f.get('redacted')),None)
        statuses=[f['value'] for f in fields if f['field'].endswith('/path_status')]
        uncertain=any(v not in ('complete','volume_relative','multiple_paths') for v in statuses)
        for f in fields:
            ptr=f['field']
            if not (ptr.startswith('/objects/') and ptr.endswith('/original') or ptr.endswith('/reconstructed_path')):continue
            if not isinstance(f.get('value'),str):continue
            recorded=normalize_path(f['value']);category='partial_or_unresolved_path'
            if not (f.get('truncated') or f.get('redacted') or uncertain) and recorded['normalized'] and wanted['normalized']:
                a=recorded['normalized'];b=wanted['normalized']
                if a==b:category='normalized_path_correspondence'
                elif recorded['kind']=='volume_relative' and re.match(r'^[a-z]:\\',b) and a==b[2:]:category='matching_hierarchy_different_or_unverified_volume' if volume and str(volume).casefold()!=b[:2] else 'matching_hierarchy_volume_unverified'
                elif ntpath.splitdrive(a)[1]==ntpath.splitdrive(b)[1]:category='matching_hierarchy_different_or_unverified_volume'
                else:category='different_directory_hierarchy'
            paths.append(dict(field=ptr,original=f['value'],category=category,truncated=bool(f.get('truncated')),redacted=bool(f.get('redacted'))))
        suitable=any(v['category'] in ('normalized_path_correspondence','matching_hierarchy_volume_unverified','matching_hierarchy_different_or_unverified_volume') for v in paths)
        rows.append(dict(evidence_id=page['evidence_id'],requested_path=selection['requested_path'],method=selection['method'],recorded_paths=paths,
            source_ids=page.get('source_ids',[]),recorded_volume_root=volume,volume_identity='unverified; original logical drive must not be inferred from acquisition drive',path_statuses=statuses,
            suitable_for_qualified_chronology=suitable,limitation='Bounded original paths; aliases and missing mappings are not resolved. Correspondence is not unique identity.'))
    return rows


def semantic_question(question):
    """Decline the retrieval fast path for relational questions; do not classify them."""
    text=question.strip().casefold()
    return bool(re.search(r'\b(before|after|origin|relationship|related|explain)\b',text) or re.match(r'^(where|why|how|could)\b',text) or text.count('?')>1)


def complete_request(question):
    """Finite retrieval/calculation vocabulary must account for the whole request.

    Unknown operations/modifiers go to the existing classifier, not a blacklist
    of investigation phrases. Literal contents are opaque, not command words.
    """
    candidates=extract(question)['items'];text=question
    for c in sorted(candidates,key=lambda c:c['start'],reverse=True):text=text[:c['start']]+' ENTITY '+text[c['end']:]
    words=set(re.findall(r"[\w-]+",text.casefold()))
    literal=bool(re.match(r'\s*(?:please )?(?:find|search|show|list|retrieve)\b',text,re.I))
    common=set('the a an all any recorded retained matching records observations references for to of named called file files script filesystem file-system metadata mft browser downloads downloaded registry prefetch evtx defender entity and'.split())
    if literal:
        return not (words-(common|set('please find search show list retrieve exact exact-only exact-path-only exact-match-only only path match normalized outside window'.split())))
    # Only complete creation/existence/time questions have a deterministic file plan.
    if words & {'created','creation'} and words & {'modified','modification'}:return False
    allowed=common|set('when was were is does it this selected referenced existed exist exists existence created creation modified modification forensic evidence establish whether on machine time timestamps'.split())
    return bool(words & {'created','creation','modified','modification','existed','exist','exists','existence'}) and not(words-allowed)
