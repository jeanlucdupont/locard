"""Bounded original entity descriptors for routing; never a second evidence store."""
import json
import ntpath
from .assistant_intake import extract,IntakeError


def historical(session,context):
    session.workspace.bound(session.scope,session.view)
    db=session.workspace.db
    ids=[context['selected']] if context.get('selected') else []
    ids+= [r[0] for r in db.execute('SELECT eid FROM evidence ORDER BY last_event DESC,eid LIMIT 32')]
    items=[];seen=set();size=0;omitted=False;groups=[]
    for eid in dict.fromkeys(ids):
        if eid not in session.known:continue
        row=db.execute('SELECT artifact FROM evidence WHERE eid=?',(eid,)).fetchone()
        if not row or row['artifact'] not in session.scope['families']:continue
        group=[]
        # Indexed EID lookup. Only intact original descriptors enter this table.
        for f in db.execute("SELECT id,pointer,value,origin FROM retained_values WHERE eid=? AND (pointer LIKE '%/target_path' OR pointer LIKE '%/download_path' OR pointer LIKE '%/reconstructed_path' OR pointer LIKE '%/filename' OR pointer IN ('/process_name','/detail/executable')) ORDER BY pointer,id LIMIT 12",(eid,)):
            value=json.loads(f['value'])
            if type(value) is not str or len(value.encode())>512 or '"' in value:continue
            candidates=extract('"'+value+'"')['items']
            if len(candidates)!=1 or candidates[0]['type'] not in ('path','filename','executable'):continue
            if (eid,value) in seen:continue
            seen.add((eid,value))
            item=dict(id='',evidence_ref=session.workspace.display_reference(eid),evidence_id=eid,
                type=candidates[0]['type'],value=value,field=f['pointer'],artifact=row['artifact'],original_event=f['origin'],
                retained_id=f['id'],authority='Retained original descriptor for routing; revalidate before retrieval or interpretation')
            group.append(item)
        # Prefer full recorded paths over basename duplicates, then interleave records.
        # This is identity variety, not an artifact-specific ranking or identity merge.
        group.sort(key=lambda v:(v['type']!='path',v['field'],v['value']))
        groups.append(group)
    for rank in range(12):
        for group in groups:
            if rank>=len(group):continue
            item=group[rank];item['id']='H'+str(len(items)+1)
            cost=len(json.dumps(item,ensure_ascii=False).encode())
            if len(items)>=16 or size+cost>8192:omitted=True;continue
            items.append(item);size+=cost
    from .workspace import signature
    return dict(contract='assistant-routing-entities-v1',read_view_id=signature(session.view),items=items,omitted=omitted,limitation='Bounded indexed history, not an exhaustive entity inventory. Selected record is context, not the only subject.')


def resolve(value,current,history,refs,scope,intents,question):
    from .assistant_temporal import resolve_proposal,explicit_families
    required={'contract','intent','candidate_ids','evidence_ref','clarification','temporal','historical_ids','evidence_refs','families'}
    if type(value) is not dict or set(value)!=required:raise IntakeError('invalid_structure','Invalid semantic proposal fields.')
    for name,maximum in [('historical_ids',1),('evidence_refs',4),('families',6)]:
        v=value[name]
        if type(v) is not list or len(v)>maximum or any(type(x) is not str for x in v) or len(set(v))!=len(v):raise IntakeError('invalid_structure','Invalid '+name+' selection.')
    byid={v['id']:v for v in history['items']}
    if any(v not in byid for v in value['historical_ids']):raise IntakeError('invalid_candidate_reference','Unknown original historical entity.')
    if any(v not in refs for v in value['evidence_refs']):raise IntakeError('invalid_evidence_reference','Unknown historical observation.')
    if any(v not in scope['families'] for v in value['families']):raise IntakeError('authorization_limitation','Proposed artifact family is outside approval.')
    base={k:v for k,v in value.items() if k not in ('historical_ids','evidence_refs','families')};base['contract']='assistant-intent-v4'
    service=value['intent']
    if service not in ('file_references','file_interaction'):
        if value['historical_ids'] or value['families']:raise IntakeError('invalid_structure','Entity retrieval parameters require a file-reference service.')
        if value['evidence_refs'] and (service!='interpret_evidence' or value['candidate_ids'] or value['evidence_ref'] is not None):raise IntakeError('invalid_structure','Multiple observations require an original-evidence interpretation.')
        result=resolve_proposal(base,current,refs,scope,intents,question)
        if value['evidence_refs']:
            result['evidence_ids']=[refs[v] for v in value['evidence_refs']]
            fresh=[v for v in current if v.get('origin')=='current_question']
            for candidate in fresh:
                originals=[v for v in history['items'] if v['evidence_id'] in result['evidence_ids']]
                def matches(v):
                    recorded=v['value'] if candidate['type']=='path' else ntpath.basename(v['value'])
                    return candidate['type'] in ('path','filename','executable') and ntpath.normcase(recorded)==ntpath.normcase(candidate['value'])
                if not any(matches(v) for v in originals):raise IntakeError('incompatible_entity','Every explicit relationship subject must match a selected retained original identity.')
            result['validated_explicit_entities']=[v['value'] for v in fresh]
        return result
    if value['clarification'] is not None:raise IntakeError('ambiguous_candidate','Clarify the intended file entity or operation before retrieval.')
    if value['temporal'] is not None or value['evidence_refs'] or value['evidence_ref'] is not None:raise IntakeError('invalid_structure','Reference retrieval requires one exact subject; no implicit secondary plan.')
    ids=value['candidate_ids'];candidates={v['id']:v for v in current}
    if type(ids) is not list or len(ids)>1 or any(type(v) is not str or v not in candidates for v in ids):raise IntakeError('invalid_candidate_reference','Choose one supplied exact file entity.')
    if len(ids)+len(value['historical_ids'])!=1:raise IntakeError('ambiguous_candidate','Choose one exact current or retained original entity.')
    subject=dict(candidates[ids[0]]) if ids else dict(byid[value['historical_ids'][0]])
    if subject['type'] not in ('path','filename','executable'):raise IntakeError('unsupported_mapping','This literal has no supported file-reference mapping; it was not shortened.')
    fresh=[v for v in current if v.get('origin')=='current_question']
    if fresh and (len(fresh)!=1 or subject['value']!=fresh[0]['value']):raise IntakeError('incompatible_entity','The proposed operation must preserve the complete explicit entity.')
    # Validate the remaining standard fields without remapping a historical path.
    base.update(intent='clarification',candidate_ids=[])
    result=resolve_proposal(base,[],refs,scope,intents,question)
    masked=question
    for c in sorted(fresh,key=lambda c:c['start'],reverse=True):masked=masked[:c['start']]+' ENTITY '+masked[c['end']:]
    explicit=explicit_families(masked)
    families=value['families'] or explicit or list(scope['families'])
    if explicit and set(families)!=set(explicit):raise IntakeError('incompatible_artifact_constraint','Explicit artifact restrictions were not preserved.')
    if any(f not in scope['families'] for f in families):raise IntakeError('authorization_limitation','Explicit artifact restriction is outside approval.')
    result.update(intent=service,clarification='',subject=subject,families=families,entities=[],evidence_id=None)
    return result


def execute(assistant,intent,context,question):
    from .assistant_temporal import original
    from .assistant_files import execute as acquire
    from .assistant_collaboration import explain
    s=assistant.session;subject=dict(intent['subject']);history=[]
    if subject.get('retained_id'):
        page=original(s,subject['evidence_id'])
        if not any(f['field']==subject['field'] and f.get('value')==subject['value'] and not f.get('truncated') and not f.get('redacted') for f in page.get('fields',[])):
            raise IntakeError('historical_original_unavailable','The retained identity could not be confirmed in the current bounded original; select or inspect it explicitly.')
        history=[page];subject['resolution']='retained_original'
        # Basename is an explicit qualified candidate query, not path identity.
        search=dict(subject,type='filename',value=ntpath.basename(subject['value']))
    else:
        subject['resolution']='current_question';search=dict(subject)
        if search['type']=='executable':search['type']='filename'
    plan=dict(contract='assistant-file-question-v1',objective='references',subject=search,subjects=[search],constraint=None,
        families=intent['families'],interpret=False,origin_eid=None,exact_only=True,
        scope={k:s.scope[k] for k in ('source_ids','start','end','families','temporal_policy')},new_search=True)
    selection=(context.get('selected'),context.get('explicit_selected'))
    answer=acquire(assistant,plan,context,question)
    context['selected'],context['explicit_selected']=selection
    if intent['intent']=='file_interaction' and selection[0] and selection[0] not in {p['evidence_id'] for p in history}:
        prior=original(s,selection[0])
        if prior.get('evidence_id'):history.append(prior)
    answer.update(service=intent['intent'],resolved_subject=subject,historical_observations=history,historical_included=len(history))
    limitations=['Recorded references do not establish opening, extraction, archive contents, successful execution or which process created another file.',
        'Prefetch referenced files are not necessarily executed images; filesystem/shortcut names and temporal proximity do not prove extraction. No archive parser, shortcut-content parser or causal attribution service was invoked.']
    if history:limitations.append('Reference retrieval uses the basename of the retained original path; matches are candidates, not proof of unique file identity.')
    answer['limitations']+=limitations
    if intent['intent']=='file_interaction' and answer.get('observations'):
        pages=list({p['evidence_id']:p for p in answer['observations']+history}.values())
        answer.update(explain(s,question,pages,answer['coverage'],context,search_summary=dict(objective=intent['intent'],subject=subject,selection=answer['selection'],limitations=limitations)))
    return answer


def record_exposure(workspace, packet, sequence):
    """Project exact routing-field disclosure, not observation/interpretation authority."""
    from .workspace import encoded,signature
    if type(packet) is not dict or packet.get('contract')!='assistant-routing-entities-v1' or packet.get('read_view_id')!=signature(json.loads(workspace.meta('read_view') or 'null')):
        raise ValueError('ROUTING_ENTITY_BINDING')
    items=packet.get('items')
    if type(items) is not list or len(items)>16:raise ValueError('ROUTING_ENTITY_LIMIT')
    for item in items:
        row=workspace.db.execute('SELECT eid,pointer,value,origin FROM retained_values WHERE id=?',(item['retained_id'],)).fetchone()
        if not row or (row['eid'],row['pointer'],row['value'],row['origin'])!=(item['evidence_id'],item['field'],encoded(item['value']),item['original_event']):
            raise ValueError('ROUTING_ENTITY_ORIGINAL_MISMATCH')
        workspace.db.execute('INSERT OR IGNORE INTO disclosures VALUES (?,?)',(sequence,row['eid']))
        workspace.db.execute("UPDATE evidence SET disclosure='possibly_exposed' WHERE eid=?",(row['eid'],))
        workspace.db.execute('INSERT OR IGNORE INTO field_exposures VALUES (?,?,?,?)',(sequence,row['eid'],row['pointer'],row['origin']))
