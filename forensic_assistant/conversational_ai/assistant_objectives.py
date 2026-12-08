"""Conservative command grammar and retrieval plans; not an evidence authority."""
import re
from .assistant_intake import IntakeError


def route(question, candidates, scope, workspace):
    from .assistant_routing import empty
    text=question.strip().rstrip('.?!').strip()
    command=re.match(r'(?i)^(?:please\s+)?(?:find|search(?:\s+for)?|show|list|retrieve)\b',text)
    refs=re.findall(r'\bE\d+\b',text)
    if re.fullmatch(r'(?i)(?:calculate|show|what is) (?:the )?elapsed time between E\d+ and E\d+',text):
        return empty('elapsed_time'),'direct_registered_question'
    if command and re.search(r'(?i)\bcommand[ -]line\b',text) and len(refs)==1:
        eid=workspace.resolve_reference(refs[0])
        if eid is None:raise IntakeError('invalid_evidence_reference','Unknown session evidence reference.')
        result=empty('command_line');result['evidence_id']=eid
        return result,'direct_registered_question'
    if re.fullmatch(r'(?i)when was (?:this|the selected) file created',text):
        return empty('process_timing'),'direct_registered_question'
    if re.fullmatch(r'(?i)(?:please )?(?:list|show|find|retrieve) (?:all |recorded |browser )*downloads',text):
        if 'browser' not in scope['families']:raise IntakeError('authorization_limitation','Browser evidence is outside approval.')
        result=empty('corroborate_incident')
        result['entities']=[dict(artifact='browser',type='browser_kind',value='download',provenance='Explicit download retrieval objective')]
        return result,'direct_literal_request'
    # Named shells are executable aliases, not incident-specific indicators.
    subjects=[c['value'] for c in candidates if c['type']=='executable' or
              c['type']=='path' and c['value'].lower().endswith(('.exe','.scr'))]
    full=re.search(r'(?i)(?:[A-Z]:/)[^\s"\']+\.exe\b',text)
    if full:subjects=[full[0]]
    if not subjects and re.search(r'(?i)\bPowerShell\b',text) and re.search(r'(?i)\b(?:executions?|activity|commands?)\b',text):
        subjects=['powershell.exe','pwsh.exe']
    focused=bool(re.search(r'(?i)\bsuspicious\b',text) and re.search(r'(?i)\b(?:executions?|activity|commands?)\b',text))
    # Additional literals/time constraints remain classifier territory. A grammar
    # match never alters authorization, and never interprets a command string.
    if not subjects or (not command and not focused):return None
    if any(c['type'] not in ('executable','path') for c in candidates):return None
    if len(subjects)>2:return None
    remainder=text
    for subject in subjects:remainder=re.sub(re.escape(subject),'',remainder,flags=re.I)
    remainder=re.sub(r'(?i)\bPowerShell\b','',remainder)
    # Unknown modifiers, times, negation and additional objectives require the
    # existing classifier. Never silently discard a requested scope restriction.
    words=set(re.findall(r'\w+',remainder.lower()))
    allowed=set('please find search for show list retrieve all recorded executions execution observations process image of the activity were was are what did run occur occurred there any suspicious commands during in authorized investigation time window'.split())
    if words-allowed:return None
    entities=[]
    for subject in subjects:
        for family,field in [('evtx','process_exact'),('evtx','evtx_text'),('prefetch','process_exact'),('defender','defender_text')]:
            if family in scope['families']:
                entities.append(dict(artifact=family,type=field,value=subject,provenance='Explicit executable objective; image matches and textual references are distinct'))
    if not entities:raise IntakeError('authorization_limitation','No supported execution evidence family is authorized.')
    result=empty('corroborate_incident');result['entities']=entities
    return result,'direct_interpretation_request' if focused else 'direct_literal_request'


def rank_candidates(candidates):
    """Registered signal/feature metadata only; stable ties, no family quotas."""
    scores={}
    for name,row in candidates:
        eid=row['evidence_id']
        signals=row.get('selection_signals',{})
        signal=2 if row.get('kind')=='recorded_security_alert' or signals.get('registered_security_event') else 1 if row.get('locard_rule_matches') else 0
        features=len(row.get('features',signals.get('features',[])))
        fields=row.get('original_fields',row.get('fields',[]))
        command=signals.get('command_available',False) or any('command' in f.get('field','').lower() and f.get('value') for f in fields)
        substantive=len({f.get('field','').rsplit('/',1)[-1] for f in fields if f.get('value') not in (None,'')})
        score=(signal,int(bool(command)),features,substantive)
        if eid not in scores or score>scores[eid]['score']:
            scores[eid]=dict(score=score,service=name,reason='recorded signal, registered execution features, substantive fields; not a verdict')
    ordered=sorted(scores,key=lambda eid:(tuple(-v for v in scores[eid]['score']),eid))
    return ordered,[dict(evidence_id=eid,**scores[eid]) for eid in ordered]


def applicable(pages):
    fields=[f for p in pages for f in p.get('fields',[])]
    keys={f['field'].rsplit('/',1)[-1].replace('_','').lower() for f in fields if f.get('value') not in (None,'')}
    values={f['field']:f.get('value') for f in fields}
    keys.update(str(f['value']).replace('_','').replace(' ','').lower() for f in fields
                if f['field'].endswith('/name') and values.get(f['field'][:-5]+'/value') not in (None,''))
    services=['inspect_original','interpret_evidence','summary']
    if any(f.get('timestamp_meaning') for f in fields):services+=['process_timing','activity_before','activity_after']
    if keys & {'commandline','parentcommandline','processcommandline','hostapplication'}:services+=['command_line']
    if keys & {'parentprocessname','parentimage','parentprocessid','parentpid'}:services+=['parent_process']
    return services


def field_priority(pointer, family):
    """Order original descriptors, never synthesize or rewrite their values."""
    key=pointer.rsplit('/',1)[-1].lower().replace('_','').replace(' ','')
    if key in ('filename','name','reconstructedpath','path','targetpath','downloadpath','keypath','valuename','valuedata','value','filesize','allocated','directory','pathstatus'):return 0
    if key in ('targetcommandline','parentcommandline','commandline','processcommandline','scriptblock','scriptblocktext'):return -1
    if key in ('processname','image','executable','newprocessname','hostapplication','process','processimage','imagepath','action','actionname','rule','ruleid','rulename','id','threatname','detectionuser','user','targetuser'):return 0
    if key in ('url','referrer','tabreferrerurl','siteurl','state','statename','pathstatus','parentprocessname','parentimage','processid','parentprocessid','subjectusername','user'):return 1
    if key=='timestamputc':return 2
    if key in ('original','originalvalue','encoding','precision','normalizationstatus','slot','evidenceid','attributesjson'):return 9
    return 4


def observation_semantics(record):
    from forensic_assistant.detections.execution_observations import EVENTS,MEANINGS
    family=record['source_type']
    if family=='evtx':
        key=(record.get('provider'),record.get('channel'),record.get('event_id'))
        from forensic_assistant.detections.discovery import DEFENDER,DEFENDER_CHANNEL,DEFENDER_EVENTS
        if key[:2]==(DEFENDER,DEFENDER_CHANNEL) and key[2] in DEFENDER_EVENTS:
            return DEFENDER_EVENTS[key[2]][1]+'; a recorded security-control action does not prove successful target execution.'
        if key in EVENTS:return MEANINGS['process_creation' if key in EVENTS[:2] else 'script_content']
    if family=='prefetch':return MEANINGS['historical_execution_indicator']
    if family in ('mft','registry','browser'):return 'Recorded artifact metadata; matching an executable name does not establish execution.'
    return 'Recorded reference or telemetry; execution and successful effects are not established by a match.'


def selection_signals(record):
    """Registered original-record features; selection metadata is not a verdict."""
    from forensic_assistant.detections.discovery import DEFENDER,DEFENDER_CHANNEL,DEFENDER_EVENTS
    from forensic_assistant.detections.execution_features import features
    commands=[record.get('command_line')]
    commands.extend(v.get('value') for v in record.get('original_event_data',[]) if 'commandline' in str(v.get('name') or '').replace(' ','').casefold())
    commands=[v for v in commands if isinstance(v,str) and v]
    found=set()
    for command in commands:found.update(features(command,record.get('process_name'),record.get('parent_process_name'))['features'])
    return dict(registered_security_event=(record.get('provider'),record.get('channel'))==(DEFENDER,DEFENDER_CHANNEL) and record.get('event_id') in DEFENDER_EVENTS,
                command_available=bool(commands),features=sorted(found),qualification='Registered selection features, not maliciousness or completed execution.')
