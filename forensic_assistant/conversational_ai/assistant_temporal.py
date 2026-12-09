"""Objective-bound temporal retrieval over the existing worker and journal."""
import json,re,time
from datetime import datetime,timedelta
from .assistant_io import operation
from .assistant_intake import IntakeError,resolve_v2
from forensic_assistant.retrieval.queries import required_time

MEANINGS=('creation','modification','event','download_start','download_end','recorded')

def duration(question):
    """Optional reliable numeric check, not a natural-language interpreter."""
    from decimal import Decimal
    units=re.findall(r'\b(?:seconds?|minutes?|hours?)\b',question,re.I)
    matches=list(re.finditer(r'(?<![\w.,+-])(\d+(?:\.\d+)?)\s*(seconds?|minutes?|hours?)\b',question,re.I))
    if not matches or len(matches)!=len(units):return None
    # Only contiguous numeric additive components are a reliable check. Alternatives
    # and mixed-word expressions stay with semantic classification/clarification.
    if re.search(r'\b(?:and|plus|half|quarter|point|minus)\s*$',question[:matches[0].start()],re.I):return None
    if any(not re.fullmatch(r'\s*(?:and|,|,\s*and)?\s*',question[left.end():right.start()],re.I) for left,right in zip(matches,matches[1:])):return None
    matches=[m.groups() for m in matches]
    value=sum(Decimal(n)*{'s':1,'m':60,'h':3600}[u[0].lower()] for n,u in matches)
    if value<=0 or value!=value.to_integral_value():raise IntakeError('invalid_interval','Use a positive duration representable in whole seconds.')
    return int(value)


def explicit_families(question):
    """Recognize named retrieval constraints, not artifact names in the anchor."""
    from .contracts import FAMILIES
    target=re.split(r'\b(?:before|after)\b',question,maxsplit=1,flags=re.I)[0]
    result=[]
    for family in FAMILIES:
        name='(?:mft|filesystem|file system)' if family=='mft' else family
        if re.search(r'\b'+name+r'\b',target,re.I) or re.search(r'\b(?:only|exclusively)\s+'+name+r'\b|\b'+name+r'\s+only\b',question,re.I):result.append(family)
    return result


def resolve_proposal(value,candidates,refs,scope,intents,question):
    if set(value)!={'contract','intent','candidate_ids','evidence_ref','clarification','temporal'}:raise IntakeError('invalid_structure','Invalid objective proposal.')
    base={k:v for k,v in value.items() if k!='temporal'};base['contract']='assistant-intent-v2'
    result=resolve_v2(base,candidates,refs,scope,intents)
    t=value['temporal'];v4=value['contract']=='assistant-intent-v4'
    if result['intent'] not in ('activity_before','activity_after'):
        if t is not None:raise IntakeError('invalid_structure','Temporal parameters require a temporal service.')
        return result
    keys={'anchor_meaning','window_seconds','interpret','families','objective'}|({'duration_requested'} if v4 else set())
    if type(t) is not dict or set(t)!=keys:raise IntakeError('invalid_structure','Incomplete temporal objective.')
    objectives=('preceding_activity','following_activity','possible_origin','browser_downloads','browser_navigation','process_creation','command_execution','security_controls','filesystem_creation','filesystem_modification','persistence')
    if t['anchor_meaning'] not in MEANINGS or type(t['interpret']) is not bool or t['objective'] not in objectives:raise IntakeError('invalid_structure','Unsupported temporal objective.')
    if t['objective']=='following_activity' and result['intent']!='activity_after' or t['objective']=='preceding_activity' and result['intent']!='activity_before':raise IntakeError('invalid_structure','Temporal direction conflict.')
    supplied=duration(question);proposed=t['window_seconds']
    if v4 and type(t['duration_requested']) is not bool:raise IntakeError('invalid_interval','Invalid duration declaration.')
    requested=t.get('duration_requested',proposed is not None or bool(re.search(r'\b(?:seconds?|minutes?|hours?)\b',question,re.I)))
    if proposed is not None and (type(proposed) is not int or not 0<proposed<=315537897599):raise IntakeError('invalid_interval','Duration must be a positive, representable whole number of seconds.')
    if supplied is not None and proposed is not None and supplied!=proposed:raise IntakeError('invalid_interval','Proposed interval contradicts the explicit numeric duration.')
    if v4 and not requested and (proposed is not None or supplied is not None or re.search(r'\b(?:seconds?|minutes?|hours?)\b',question,re.I)):raise IntakeError('invalid_interval','Conflicting duration declaration.')
    if requested and proposed is None and supplied is None:raise IntakeError('ambiguous_interval','Clarify the intended duration; no default was substituted.')
    t=dict(t,window_seconds=proposed if proposed is not None else supplied or 300)
    if type(t['families']) is not list or any(type(f) is not str for f in t['families']) or len(t['families'])!=len(set(t['families'])) or any(f not in scope['families'] for f in t['families']):raise IntakeError('authorization_limitation','Artifact scope is not authorized.')
    explicit=explicit_families(question)
    if any(f not in scope['families'] for f in explicit):raise IntakeError('authorization_limitation','Requested artifact family is outside approval.')
    if explicit and set(t['families'])!=set(explicit):raise IntakeError('incompatible_artifact_constraint','Temporal proposal must preserve explicit artifact constraints.')
    if t['objective'] in ('browser_downloads','browser_navigation'):
        if 'browser' not in scope['families']:raise IntakeError('authorization_limitation','Browser evidence is outside approval.')
        if t['families'] and t['families']!=['browser']:raise IntakeError('incompatible_artifact_constraint','Browser-only objective conflicts with selected families.')
        t['families']=['browser']
    t['explicit_families']=explicit
    result['temporal']=t
    return result


def original(session,eid):
    """Use one hash-checked intact worker result within the pinned session view."""
    from forensic_assistant.investigation_ai.storage import DirectoryGuard,local_path
    from forensic_assistant.investigation_ai.transcript import digest
    session.checkpoint();session.workspace.bound(session.scope,session.view)
    row=session.workspace.db.execute("SELECT e.offset,e.length,v.hash FROM actions a JOIN event_locations e ON e.event=a.result_event JOIN events v ON v.sequence=e.event WHERE a.tool='preliminary_original' AND a.status='completed' AND json_extract(a.arguments,'$.evidence_id')=? AND json_extract(a.arguments,'$.limit')=40 ORDER BY e.event DESC LIMIT 1",(eid,)).fetchone()
    if row:
        path=local_path(session.journal.path)
        if path.name!=session.workspace.meta('session'):raise ValueError('WORKSPACE_AUTHORITY_CHANGED')
        with DirectoryGuard(path):
            with (path/'events.jsonl').open('rb') as f:f.seek(row['offset']);raw=f.read(row['length'])
        event=json.loads(raw)
        if event['hash']!=row['hash'] or digest({k:v for k,v in event.items() if k!='hash'})!=row['hash']:raise ValueError('WORKSPACE_EVENT_HASH')
        d=event['data']
        if event['kind']!='tool_result' or d['name']!='preliminary_original' or d['result'].get('evidence_id')!=eid:raise ValueError('WORKSPACE_EVENT_CONFLICT')
        session.event('assistant_temporal_original_reuse',dict(evidence_id=eid,original_event=event['sequence']))
        return d['result']
    return operation(session,'preliminary_original',dict(evidence_id=eid,limit=40))


def anchors(page,meaning):
    groups={}
    for field in page.get('fields',[]):
        if field.get('truncated') or field.get('redacted') or not field.get('timestamp_meaning'):continue
        label=field['timestamp_meaning'].casefold();pointer=field['field']
        if meaning!='event' and pointer=='/timestamp_utc':continue
        eligible={'creation':'creat' in label,'modification':'modif' in label or 'modified' in label,'event':page['artifact'] in ('evtx','defender') and pointer=='/timestamp_utc','download_start':'download' in label and 'start' in label,'download_end':'download' in label and any(x in label for x in ('end','complet')),'recorded':True}[meaning]
        if not eligible:continue
        try:clock=required_time(field['value'])
        except (ValueError,TypeError):continue
        groups.setdefault(clock,[]).append(field)
    return [dict(evidence_id=page['evidence_id'],timestamp=clock,fields=fields,meanings=list(dict.fromkeys(f['timestamp_meaning'] for f in fields)),qualification='Recorded timestamps; equal values are not independent corroboration or clock verification.') for clock,fields in sorted(groups.items())]


def shift(value,seconds):
    return (datetime.strptime(value[:19],'%Y-%m-%dT%H:%M:%S')+timedelta(seconds=seconds)).strftime('%Y-%m-%dT%H:%M:%S')+value[19:]


def after(value):
    n=int(value[20:29])+1
    return value[:20]+str(n).zfill(9)+'Z' if n<1000000000 else shift(value,1)[:20]+'000000000Z'


def execute(assistant,service,intent,context,question,chosen=None):
    s=assistant.session;started=time.monotonic()
    objective=context.get('investigative_objective',{})
    spec=intent.get('temporal') or dict(anchor_meaning=objective.get('anchor_meaning','recorded'),window_seconds=duration(question) or 300,interpret=assistant.turn_reasoning, families=[],objective='preceding_activity' if service=='activity_before' else 'following_activity')
    explicit=explicit_families(question)
    if any(f not in s.scope['families'] for f in explicit):raise IntakeError('authorization_limitation','Requested artifact family is outside approval.')
    if not intent.get('temporal') and explicit:spec=dict(spec,families=explicit)
    if spec['objective'] in ('process_creation','command_execution','security_controls','filesystem_creation','filesystem_modification','persistence'):
        return assistant.result(service,'not_assessable',answer_text='This focused temporal objective is not yet supported: '+spec['objective'].replace('_',' ')+'. No generic timeline was substituted.')
    eid=intent.get('evidence_id') or context.get('selected')
    if not eid:return assistant.result(service,'not_assessable',answer_text='Select an original observation to anchor this investigation.')
    page=original(s,eid);choices=anchors(page,spec['anchor_meaning'])
    info=dict(objective=spec['objective'],anchor_meaning=spec['anchor_meaning'],equivalent_values_consolidated=any(len(v['fields'])>1 for v in choices),anchor_candidates=len(choices))
    if chosen is not None:choices=[v for v in choices if v['timestamp']==chosen]
    if len(choices)!=1:
        context['temporal_pending']=dict(service=service,intent=dict(intent,temporal=spec),question=question,choices=choices)
        context['temporal_unavailable']=not choices
        if not choices:context.pop('temporal_pending',None)
        return assistant.result(service,'ambiguous' if choices else 'not_assessable',anchor_choices=choices,temporal_diagnostics=info,answer_text='Which '+spec['anchor_meaning'].replace('_',' ')+' timestamp should anchor the investigation?' if choices else 'No intact '+spec['anchor_meaning'].replace('_',' ')+' timestamp is available on the bounded original page. Use /original for further inspection.',limitations=['No arbitrary clock was selected. Equal times do not establish corroboration.'])
    anchor=choices[0];clock=anchor['timestamp'];scope=s.scope
    if not scope['start']<=clock<scope['end']:return assistant.result(service,'not_assessable',answer_text='The original anchor lies outside the approved interval; no search was performed.')
    try:
        requested=(shift(clock,-spec['window_seconds']),clock) if service=='activity_before' else (after(clock),shift(clock,spec['window_seconds']))
    except (OverflowError,ValueError):return assistant.result(service,'not_assessable',answer_text='Requested duration cannot be represented; no search was performed.')
    start=max(scope['start'],requested[0]);end=min(scope['end'],requested[1])
    if start>=end:return assistant.result(service,'not_assessable',answer_text='No requested interval lies within approval; no search was performed.')
    available=json.loads(s.workspace.meta('artifact_availability') or '{}');families=spec['families'] or list(scope['families'])
    families=[f for f in families if available.get(f)!='unavailable']
    sources=[v for v in page.get('source_ids',[]) if v in scope['source_ids']]
    context.pop('temporal_pending',None);context['temporal_unavailable']=False
    context['temporal_request']=spec;context['temporal_anchor']=eid
    s.event('preliminary_intake',dict(mode='temporal',scope={k:scope[k] for k in ('source_ids','start','end','families')},question=question))
    rows=[];coverage=[];candidate_counts=[]
    order='desc' if service=='activity_before' else 'asc'
    for source in sources:
        for family in families:
            # Separate actual downloads from navigation before pagination. A visit
            # sample cannot stand in for a search of the download population.
            kinds=([('download' if spec['objective']=='browser_downloads' else 'visit')] if spec['objective'] in ('browser_downloads','browser_navigation') else ['download','visit']) if family=='browser' else [None]
            for kind in kinds:
                args=dict(source_id=source,artifact=family,start=start,end=end,limit=5,temporal_order=order)
                if kind:args['browser_kind']=kind
                result=operation(s,'timeline',args)
                candidates=[r for r in result.get('records',[]) if r['evidence_id']!=eid]
                rows.extend(dict(r,temporal_category=kind or family) for r in candidates)
                candidate_counts.append(dict(family=family,category=kind or family,returned=len(candidates)))
                coverage.append(dict(tool='timeline',arguments=args,operation_failed=bool(result.get('operation_failed')),coverage=result.get('coverage') or dict(complete=not result.get('has_more',False) and not result.get('operation_failed',False),returned_observations=len(candidates)),next_offset=result.get('next_offset')))
    ids,ranking=select_candidates(rows)
    pages=[]
    for item in ids[:4]:
        value=original(s,item)
        if value.get('evidence_id'):pages.append(value)
    info.update(selected_objective=spec['objective'],explicit_families=spec.get('explicit_families',explicit),selected_families=families,interpreted_seconds=spec['window_seconds'],candidate_order=order,candidate_counts=candidate_counts,ranking=ranking,unique_candidates=len(ids),omitted_candidates=max(0,len(ids)-len(pages)))
    # Rank within the bounded retrieved set, then display the selected set chronologically.
    clocks={}
    for row in rows:
        clocks.setdefault(row['evidence_id'],[]).extend(t for t in row.get('timestamps',[]) if t.get('timestamp_utc') and start<=required_time(t['timestamp_utc'])<end)
    pages.sort(key=lambda p:(min((required_time(t['timestamp_utc']) for t in clocks.get(p['evidence_id'],[])),default=end),p['evidence_id']))
    from .assistant_search import begin
    context['entities']=[]
    brief=dict(original_pages=pages,searches=coverage,selection={'mode':'ranked'})
    begin(s,context,brief)
    # The anchor itself is not a newly discovered surrounding event.
    for cursor in context['search_cursors']:cursor['pending']=[v for v in cursor['pending'] if v!=eid]
    context['temporal_search']=True;context['selected']=eid;context['explicit_selected']=eid
    historical=[page];prior=context.get('historical_event')
    if prior and prior!=eid:
        old=original(s,prior)
        if old.get('evidence_id'):historical.append(old)
    interval=dict(requested_start=requested[0],requested_end=requested[1],start=start,end=end,clipped=(start,end)!=requested,direction=service,window_seconds=spec['window_seconds'])
    from .assistant_collaboration import elapsed
    derived=[]
    for observed in pages:
        eligible=[]
        for field in observed['fields']:
            if not field.get('timestamp_meaning') or field['field']=='/timestamp_utc' or field.get('truncated') or field.get('redacted'):continue
            try:
                if start<=required_time(field['value'])<end:eligible.append(field)
            except (ValueError,TypeError):continue
        if eligible:
            first=min(eligible,key=lambda f:(required_time(f['value']),f['field']))
            try:derived.append(elapsed([observed,page],[first['field'],anchor['fields'][0]['field']]))
            except ValueError:pass
    from .assistant_search import more
    answer=assistant.result(service,'observations_returned' if pages else 'search_failed' if any(c['operation_failed'] for c in coverage) else 'no_observations_returned',observations=[dict(p,directional_timestamps=clocks.get(p['evidence_id'],[])) for p in pages],historical_observations=historical,historical_included=len(historical),coverage=coverage,anchor=anchor,interval=interval,derived=derived,temporal_diagnostics=info,subject=objective.get('subject'),more_available=more(context),answer_text='Recorded activity in the approved interval '+start+' to '+end+':',limitations=['Selected observations, not an exhaustive origin finding. Matching paths and proximity do not prove delivery, execution or causation. Source metadata and clocks are unverified; additional matching observations may remain.'])
    answer['selection']=dict(omitted_for_selection=info['omitted_candidates'],candidate_count=info['unique_candidates'])
    if spec['objective'] in ('browser_downloads','browser_navigation'):
        noun='download' if spec['objective']=='browser_downloads' else 'navigation'
        status='matching_records_found' if pages else 'search_failed' if any(c['operation_failed'] for c in coverage) else 'evidence_unavailable' if not families else 'search_not_performed' if not coverage else 'search_incomplete' if more(context) else 'completed_no_matches'
        answer['objective_search_status']=status
        answer['answer_text']=('Recorded '+noun+' observations:' if pages else 'Focused '+noun+' search: '+status.replace('_',' ')+'. This does not establish absence outside recorded coverage.')+' Interval '+start+' to '+end+'.'
        answer['limitations'].append('Browser navigation is not a download; a download record does not necessarily establish successful completion.')
    if interval['clipped']:answer['limitations'].append('The requested interval was clipped to analyst approval; no evidence outside it was searched.')
    if spec['interpret'] and pages:
        from .assistant_collaboration import explain
        answer.update(explain(s,question,pages+historical,coverage,context,derived=derived,search_summary=dict(objective=spec,anchor=anchor,interval=interval,subject=objective.get('subject'),selection=answer['selection'],candidate_counts=candidate_counts,coverage_limitation='Only represented originals can support interpretation; remaining candidates and pages are not absence evidence.')))
    s.event('assistant_temporal_timing',dict(seconds=time.monotonic()-started,anchor_candidates=info['anchor_candidates'],families=families,clipped=interval['clipped']))
    return answer


def select_candidates(rows):
    """Diversify redundant preview signatures without deleting original identities."""
    from .assistant_objectives import rank_candidates
    ranked,reasons=rank_candidates([('timeline',r) for r in rows])
    representative={r['evidence_id']:r for r in reversed(rows)}
    seen={};primary=[];repeats=[]
    # Actual downloads are directly relevant to delivery/origin. No family quota.
    scores={v['evidence_id']:v['score'] for v in reasons}
    proximity={eid:i for i,eid in reversed(list(enumerate(r['evidence_id'] for r in rows)))}
    def priority(eid):
        signal,command,features,substantive=scores[eid]
        return (-signal,-command,-features,-int(representative[eid].get('temporal_category')=='download'),-substantive,proximity[eid],eid)
    ranked.sort(key=priority)
    for eid in ranked:
        row=representative[eid];category=row.get('temporal_category')
        fields=row.get('fields',[])
        urls=[f['value'] for f in fields if f.get('field','').endswith('/url') and isinstance(f.get('value'),str) and not f.get('truncated')]
        key=(category,tuple(urls)) if category=='visit' and urls else None
        if key and key in seen:repeats.append(eid)
        else:
            primary.append(eid)
            if key:seen[key]=eid
    order=primary+repeats
    return order,[dict(evidence_id=eid,reason='repeated navigation URL deferred, retained for continuation' if eid in repeats else 'download objective relevance, registered signal and substantive fields',rank=i+1) for i,eid in enumerate(order)]
