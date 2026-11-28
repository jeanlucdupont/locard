"""Answer-first projection only; never mutate authoritative service results."""
import json
from forensic_assistant.terminal import safe_span_text

HEADINGS={'command_line':'Recorded command line:', 'process_timing':'Recorded times (timestamp meanings preserved):',
 'parent_process':'Recorded parent identity:', 'inspect_original':'Original evidence:', 'interpret_evidence':'AI interpretation — unverified',
 'summary':'Investigation summary', 'exploratory':'Preliminary findings'}


def render(answer,*,technical=False,all_actions=False):
    if technical:return safe_span_text(json.dumps(answer,ensure_ascii=False,indent=2))
    service=answer['service'];pages=answer.get('observations',[]);refs=answer.get('display_refs',{})
    def ref(eid):return refs.get(eid) or 'Unaliased record (use /details)'
    headline=answer.get('answer_text')
    if not headline:
        if service in ('activity_before','activity_after'):
            direction='preceding' if service=='activity_before' else 'following'
            failed=any(c.get('operation_failed') for c in answer.get('coverage',[]))
            headline=('Returned '+direction+' observations:' if pages else 'The surrounding-activity search failed or was unavailable; no absence conclusion is possible.' if failed else 'The timestamp anchor was unavailable or ambiguous.' if answer['status']=='not_assessable' else 'No '+direction+' observations were returned in the five-minute period examined. The search was bounded; additional activity cannot be excluded.')
        elif answer['status']=='matching_evidence_not_found':headline='No matching retained observations were returned. This does not establish that the activity did not occur.'
        elif answer['status']=='matching_indicator_found':headline='Found retained observations matching the supplied indicator. The complete incident narrative is not thereby confirmed.'
        elif answer['status']=='ambiguous':headline='Several observations match. Select a record before continuing.'
        elif not pages and service in ('parent_process','command_line','process_timing'):
            headline={'parent_process':'No recorded parent identity was returned in the examined fields.','command_line':'No recorded command line was returned in the examined fields.','process_timing':'No unambiguous recorded time was returned in the examined fields.'}[service]
        else:headline=HEADINGS.get(service,answer['status'].replace('_',' ').capitalize())
    lines=['Locard > '+headline]
    if answer.get('interpretation'):
        prose=answer['interpretation']
        for eid,alias in refs.items():
            if alias:prose=prose.replace(eid,alias)
        lines.append(prose)
    if answer.get('narrative'):lines.append('Incident (investigator assertion): '+answer['narrative'])
    if answer.get('indicators'):lines.append('Supplied indicators: '+', '.join(e['value'] for e in answer['indicators']))
    if answer.get('chronology'):
        lines.append('Recorded chronology (clock order only):')
        lines.extend('  '+r['value']+' — '+r['meaning']+' ['+ref(r['evidence_id'])+']' for r in answer['chronology'])
    selection=answer.get('selection')
    if selection:lines.append(f"Candidates selected from: {selection['candidates']} | hydrated: {selection['hydrated']} | displayed: {len(pages)}. Selection is not a complete population count.")
    if answer.get('availability'):lines.append('Retained artifact availability: '+', '.join(k+' '+str(v) for k,v in answer['availability'].items()))
    for search in answer.get('coverage',[]):
        args=search.get('arguments',{})
        terms=[k+'='+str(v) for k,v in args.items() if k not in ('source_id','start','end','offset','limit','presentation')]
        if terms:lines.append('Searched: '+', '.join(terms))
        counts=search.get('coverage',{})
        if counts:lines.append('Recorded search coverage: '+', '.join(k.replace('_',' ')+'='+str(v) for k,v in counts.items()))
    for page in pages:
        lines.append(ref(page['evidence_id'])+' — '+str(page.get('artifact','retained observation')))
        fields=page.get('fields',[]);displayed=[]
        # Hide nulls only in concise view. Do not combine different timestamp semantics.
        for field in fields:
            if field.get('value') is None or field.get('value')=='':continue
            pointer=field['field']
            if pointer in ('/id','/file_sha256','/source_file','/record_offset','/event_data_json') or pointer.startswith(('/context/','/source/','/source_locations/')):continue
            if pointer.startswith('/original_event_data/'):
                stem=pointer.rsplit('/',1)[0]
                names=[f['value'] for f in fields if f['field']==stem+'/name']
                values=[f['value'] for f in fields if f['field']==stem+'/value']
                normalized={'CommandLine':'/command_line','NewProcessName':'/process_name','ParentProcessName':'/parent_process_name'}
                if names and values and any(f['field']==normalized.get(names[0]) and f['value']==values[0] and not f.get('truncated') and not f.get('redacted') for f in fields):continue
            # A repeated identical descriptor can be deduplicated; different pointers stay distinct.
            if field in displayed:continue
            displayed.append(field)
            label=pointer.rsplit('/',1)[-1].replace('_',' ')
            value=str(field['value']);flags=[k for k in ('truncated','redacted') if field.get(k)]
            lines.append('  '+label+': '+value+(' ['+', '.join(flags)+']' if flags else ''))
            if field.get('timestamp_meaning'):lines.append('    Meaning: '+field['timestamp_meaning'])
        for stamp in page.get('directional_timestamps',[]):lines.append('  Recorded time: '+str(stamp.get('timestamp_utc'))+' — '+str(stamp.get('meaning') or stamp.get('source') or 'Unknown meaning'))
    consolidated=answer.get('consolidated')
    if consolidated:
        if consolidated.get('notes_omitted_for_bytes'):lines.append(str(consolidated['notes_omitted_for_bytes'])+' additional notes omitted by the summary byte limit; retained in the journal.')
        for kind,title in [('interpretation','AI interpretations — unverified'),('unresolved','Unresolved questions'),('limitation','Recorded coverage limitations')]:
            if consolidated['notes'][kind]:lines.append(title);lines.extend('  '+str(v) for v in consolidated['notes'][kind])
        if consolidated.get('next_offset') is not None:lines.append('Additional findings available: /summary next')
    if answer.get('selected_ref'):lines.append('Current record: '+answer['selected_ref'])
    limitations=list(dict.fromkeys(v if isinstance(v,str) else json.dumps(v,sort_keys=True) for v in answer.get('limitations',[])))
    lines.extend('Limitation: '+v for v in limitations[:3])
    if len(limitations)>3:lines.append('Additional limitations: /details')
    if answer.get('coverage'):lines.append('Coverage is bounded. Search arguments, failures and continuation details: /details')
    actions=[(i,v) for i,v in enumerate(answer.get('suggestions',[]),1) if '@' not in v['intent']]
    records=[(i,v) for i,v in enumerate(answer.get('suggestions',[]),1) if '@' in v['intent']]
    if actions:
        lines.append('Suggested actions (or type your own question):')
        lines.extend(str(i)+'. '+v['question'] for i,v in (actions if all_actions else actions[:5]))
        if len(actions)>5 and not all_actions:lines.append('/actions shows all available actions; /summary, /status, /exit remain available.')
    if records:
        lines.append('Matching records — choose a number or /select E#:')
        lines.extend(str(i)+'. '+str(answer.get('record_choices',{}).get(v['intent'].split('@',1)[1],'record')) for i,v in records)
    if pages:lines.append('/original shows full original fields and identity; /details shows coverage and technical details.')
    return safe_span_text('\n'.join(lines))
