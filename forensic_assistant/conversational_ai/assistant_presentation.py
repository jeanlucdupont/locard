"""Answer-first projection only; never mutate authoritative service results."""
import json
import re
from forensic_assistant.terminal import safe_span_text

HEADINGS={'command_line':'Recorded command line:', 'process_timing':'Recorded times (timestamp meanings preserved):',
 'parent_process':'Recorded parent identity:', 'inspect_original':'Original evidence:', 'interpret_evidence':'AI interpretation — unverified',
 'summary':'Investigation summary', 'exploratory':'Preliminary findings'}


def render(answer,*,technical=False,all_actions=False):
    if technical:return safe_span_text(json.dumps(answer,ensure_ascii=False,indent=2))
    service=answer['service'];pages=answer.get('observations',[])+answer.get('historical_observations',[]);refs=answer.get('display_refs',{})
    def ref(eid):return refs.get(eid) or 'Unaliased record (use /details)'
    def prose(text):
        text=str(text)
        for eid,alias in sorted(refs.items(),key=lambda pair:-len(pair[0])):
            if alias:text=text.replace(eid,alias)
        for pointer in sorted({f['field'] for p in pages for f in p.get('fields',[])},key=len,reverse=True):
            label=pointer.rsplit('/',1)[-1].replace('_',' ')
            text=re.sub(r'(?<![\w:])'+re.escape(pointer)+r'(?![\w/])',lambda _:label,text)
        return text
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
    for subject in answer.get('subject_choices',[]):lines.append('  Candidate file: '+subject['value']+' (retained original; specify the intended path)')
    if answer.get('interpretation'):lines.append(prose(answer['interpretation']))
    if answer.get('interpretation_failure'):lines.append('AI interpretation unavailable ('+answer['interpretation_failure']+'); original observations retained. No retry was made.')
    if answer.get('interpretation'):lines.append('AI interpretation and answer status are unverified; citations do not prove entailment.')
    for item in answer.get('analyst_context',{}).get('items',[]):lines.append('Investigator context '+item['id']+' (unverified): '+item['statement'])
    if answer.get('pending_context_question'):lines.append('Unanswered context question: '+answer['pending_context_question'])
    if answer.get('context_question'):lines.append('Context question: '+answer['context_question']+' You may answer naturally, use /context, or continue investigating.')
    if answer.get('narrative'):lines.append('Original investigative input: '+answer['narrative'])
    if answer.get('indicators'):lines.append('Supplied indicators: '+', '.join(dict.fromkeys(e['value'] for e in answer['indicators'])))
    if answer.get('chronology') and not pages:
        lines.append('Recorded chronology (clock order only):')
        lines.extend('  '+r['value']+' — '+r['meaning']+' ['+ref(r['evidence_id'])+']' for r in answer['chronology'])
    selection=answer.get('selection',{})
    if selection.get('omitted_for_selection') or selection.get('omitted_for_capacity'):
        lines.append('Additional retrieved evidence was not included in this answer; use /more and /details.')
    unavailable=[k for k,v in answer.get('availability',{}).items() if v=='unavailable']
    if unavailable:lines.append('Unavailable evidence families: '+', '.join(unavailable))
    for search in answer.get('coverage',[]):
        if search.get('failure_code')=='TOOL_REJECTED':lines.append('Search rejected by tool validation; no absence conclusion. Exact diagnostics: /details')
        if search.get('operation_failed') or search.get('status')=='failed':lines.append('A search failed; no absence conclusion is possible. See /details.')
        coverage=search.get('coverage',{})
        incomplete=search.get('status')=='incomplete' or any(coverage.get(k) is False for k in ('complete','analysis_complete','counts_complete'))
        if incomplete:lines.append('Search coverage is incomplete; additional observations may remain.')
    if answer.get('resolved_subject'):lines.append('Investigative subject: '+str(answer['resolved_subject']['value'])+' (original identity retained; references are qualified candidates)')
    if answer.get('path_correspondence'):lines.append('Requested path: '+answer['path_correspondence'][0]['requested_path'])
    if answer.get('anchor') and answer.get('subject',{}):lines.append('Subject: '+str(answer['subject'].get('value','selected original')))
    if answer.get('interval'):lines.append('Requested window: '+str(answer['interval']['window_seconds'])+' seconds '+('before' if answer['interval']['direction']=='activity_before' else 'after')+' the anchor; actual searched interval shown above.')
    if answer.get('anchor'):
        anchor=answer['anchor'];lines.append('Anchor: '+ref(anchor['evidence_id'])+' - '+' / '.join(anchor['meanings'])+' - '+anchor['timestamp'])
        lines.append(anchor['qualification'])
    for page in pages:
        if page in answer.get('historical_observations',[]):lines.append('Earlier observation — context, not a new search match:' if answer.get('interval') else 'Earlier observation — context, not a new filesystem match:')
        lines.append(ref(page['evidence_id'])+' — '+str(page.get('artifact','retained observation')))
        for comparison in answer.get('path_correspondence',[]):
            if comparison['evidence_id']!=page['evidence_id']:continue
            lines.append('  Retrieval: '+comparison['method'].replace('_',' ')+'; '+comparison['volume_identity'])
            if comparison['recorded_volume_root']:lines.append('  Recorded original volume root: '+str(comparison['recorded_volume_root'])+' (source metadata, not independently verified)')
            shown_paths=set()
            for path in comparison['recorded_paths']:
                key=(path['category'],path['original'])
                if key in shown_paths:continue
                shown_paths.add(key)
                lines.append('  Path correspondence: '+path['category'].replace('_',' ')+' - '+path['original'])
        if page.get('match_basis_omitted'):lines.append('  Some match metadata omitted by the bounded result size; no additional match meaning is inferred.')
        for basis in page.get('match_basis',[]):
            lines.append('  Match: '+basis['category'].replace('_',' ')+'; recorded role '+basis['role']+('' if basis['original_available'] else '; matching original field unavailable on this bounded page'))
        if page.get('artifact')=='prefetch' and any('referenc' in b['role'] for b in page.get('match_basis',[])):lines.append('  A Prefetch referenced file is not evidence that this file itself executed.')
        fields=page.get('fields',[]);displayed=[]
        if page.get('observation_semantics'):lines.append('  '+page['observation_semantics'])
        substantive=False
        stamps={}
        # Hide nulls only in concise view. Do not combine different timestamp semantics.
        for field in fields:
            if field.get('value') is None or field.get('value')=='':continue
            pointer=field['field']
            if service=='summary':
                from .preliminary import semantic_category
                if not semantic_category(pointer) and not field.get('timestamp_meaning'):continue
            if pointer in ('/id','/file_sha256','/source_file','/record_offset','/event_data_json') or pointer.startswith(('/context/','/source/','/source_locations/')):continue
            if pointer.startswith('/original_event_data/'):
                if not pointer.endswith('/value'):continue
                stem=pointer.rsplit('/',1)[0]
                names=[f['value'] for f in fields if f['field']==stem+'/name']
                values=[f['value'] for f in fields if f['field']==stem+'/value']
                normalized={'CommandLine':'/command_line','NewProcessName':'/process_name','ParentProcessName':'/parent_process_name'}
                if names and values and any(f['field']==normalized.get(names[0]) and f['value']==values[0] and not f.get('truncated') and not f.get('redacted') for f in fields):continue
            if pointer.startswith('/timestamps/') and not pointer.endswith('/timestamp_utc'):continue
            if pointer.rsplit('/',1)[-1] in ('original_value','encoding','precision','ordinal','evidence_id','attributes_json'):continue
            if field.get('timestamp_meaning'):
                stamps.setdefault(str(field['value']),[]).append(field['timestamp_meaning']);continue
            # A repeated identical descriptor can be deduplicated; different pointers stay distinct.
            if field in displayed:continue
            displayed.append(field)
            label=pointer.rsplit('/',1)[-1].replace('_',' ')
            if pointer.startswith('/objects/') and pointer.endswith('/original'):label='Matching recorded object'
            if pointer.startswith('/original_event_data/') and names:label=str(names[0])
            substantive=True
            value=str(field['value']);flags=[k for k in ('truncated','redacted') if field.get(k)]
            lines.append('  '+label+': '+value+(' ['+', '.join(flags)+']' if flags else ''))
            if field.get('timestamp_meaning'):lines.append('    Meaning: '+field['timestamp_meaning'])
        for value,meanings in stamps.items():lines.append('  '+value+'  -  '+'; '.join(dict.fromkeys(meanings)))
        if not substantive:lines.append('  Identifying fields unavailable on this page; inspect /original.')
        for stamp in page.get('directional_timestamps',[]):lines.append('  Recorded time: '+str(stamp.get('timestamp_utc'))+' — '+str(stamp.get('meaning') or stamp.get('source') or 'Unknown meaning'))
    consolidated=answer.get('consolidated')
    for comparison in answer.get('derived',[]):
        if comparison.get('contract')=='assistant-clock-difference-v1':
            lines.append('Recorded clock difference: '+comparison['seconds']+' seconds (second minus first).')
            for support in comparison['supports']:lines.append('  '+ref(support['evidence_id'])+': '+support['timestamp_meaning'])
            lines.append('  '+comparison['limitation'])
    if consolidated:
        if consolidated.get('notes_omitted_for_bytes'):lines.append(str(consolidated['notes_omitted_for_bytes'])+' additional notes omitted by the summary byte limit; retained in the journal.')
        for kind,title in [('interpretation','AI interpretations — unverified'),('unresolved','Unresolved questions'),('limitation','Recorded coverage limitations')]:
            if consolidated['notes'][kind]:lines.append(title);lines.extend('  '+prose(v) for v in dict.fromkeys(str(v) for v in consolidated['notes'][kind]))
        if consolidated.get('next_offset') is not None:lines.append('Additional findings available: /summary next')
    if answer.get('original_indicators'):lines.append('Original indicators: '+', '.join(dict.fromkeys(e['value'] for e in answer['original_indicators'])))
    if answer.get('search_history'):
        lines.append('Search history (returned records, not proof of absence):')
        for h in answer['search_history']:
            lines.append('  '+', '.join(dict.fromkeys(i['value'] for i in h['indicators']))+'  -  '+str(len(h['evidence_ids']))+' displayed on this page'+('; further pages available' if h['more'] else '; no further page recorded'))
        if answer.get('search_history_more'):lines.append('Additional search history retained in journal; summary history capped at 80 pages / 16 KiB.')
    if answer.get('recommendations'):
        for label,values in answer['recommendations'].items():
            lines.append(label.replace('_',' ').capitalize()+':');lines.extend('  '+v for v in values)
    if answer.get('more_available'):lines.append('More matching records available: /more (bounded page, no AI disclosure).')
    if service in ('file_evidence','matching_records') and answer.get('search_counts',{}).get('total_matches') is None:lines.append('Total matching population is unknown; no extra count query was run.')
    if service=='inspect_original' and pages and answer.get('inspection_phase')!='overview':lines.append('Further original fields: /original next' if pages[0].get('next_offset') is not None else 'End of this original page; use /original to inspect from the beginning.')
    if answer.get('selected_ref'):lines.append('Current record: '+answer['selected_ref'])
    limitations=list(dict.fromkeys(v if isinstance(v,str) else json.dumps(v,sort_keys=True) for v in answer.get('limitations',[])))
    material={'command_line':'Recorded command arguments do not establish completed effects.', 'process_timing':'Timestamp meanings differ; recorded clock order does not establish causality or clock accuracy.', 'parent_process':'Only recorded parent identity is shown; missing parent fields do not prove absence.', 'interpret_evidence':'AI interpretation is unverified.'}
    if service in material:lines.append('Limitation: '+material[service]+' Full qualifications: /details')
    else:lines.extend('Limitation: '+v for v in limitations[:2])
    if len(limitations)>3:lines.append('Additional limitations: /details')
    if answer.get('coverage'):lines.append('Coverage is bounded. Search arguments, failures and continuation details: /details')
    actions=[(i,v) for i,v in enumerate(answer.get('suggestions',[]),1) if '@' not in v['intent']]
    records=[(i,v) for i,v in enumerate(answer.get('suggestions',[]),1) if '@' in v['intent']]
    if actions:
        lines.append('Suggested actions (or type your own question):')
        lines.extend(str(i)+'. '+v['question'] for i,v in (actions if all_actions else actions[:5]))
        if len(actions)>5 and not all_actions:lines.append('/actions shows all available actions; /summary, /status, /exit remain available.')
    if records:
        lines.append('Matching records — select a reference:')
        lines.extend(str(i)+'. '+ref(v['intent'].split('@',1)[1])+' - '+v['question'] if answer.get('history_choices') else '/select '+str(answer.get('record_choices',{}).get(v['intent'].split('@',1)[1],'record')) for i,v in records)
    if pages:lines.append('/original shows full original fields and identity; /details shows coverage and technical details.')
    seen=set();output=[]
    for line in lines:
        warning=line.startswith(('Search coverage','Coverage is','Limitation:','Additional limitations:','A search failed','Search rejected'))
        if warning and line in seen:continue
        if warning:seen.add(line)
        output.append(line)
    return safe_span_text('\n'.join(output))
