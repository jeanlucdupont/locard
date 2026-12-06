"""Journal-derived useful memory. Never an evidence or authorization authority."""
import json,re
from .workspace import encoded,signature

SCHEMA='''
CREATE TABLE retained_values(id TEXT PRIMARY KEY,eid TEXT NOT NULL,pointer TEXT NOT NULL,value TEXT NOT NULL,
 meaning TEXT,descriptor TEXT NOT NULL,origin INTEGER NOT NULL REFERENCES events(sequence),
 verified INTEGER REFERENCES events(sequence),disclosed INTEGER NOT NULL DEFAULT 0);
CREATE INDEX retained_identity ON retained_values(eid,pointer,value,meaning);
CREATE INDEX retained_verified ON retained_values(verified,id);
CREATE INDEX retained_disclosed ON retained_values(disclosed,eid,id);
CREATE TABLE retained_origins(id TEXT NOT NULL REFERENCES retained_values(id),event INTEGER NOT NULL REFERENCES events(sequence),PRIMARY KEY(id,event));
CREATE TABLE event_locations(event INTEGER PRIMARY KEY REFERENCES events(sequence),offset INTEGER NOT NULL,length INTEGER NOT NULL);
CREATE TABLE retained_actions(id TEXT PRIMARY KEY REFERENCES actions(id),normalized TEXT NOT NULL,event INTEGER NOT NULL REFERENCES events(sequence),summary TEXT NOT NULL);
CREATE INDEX retained_action_query ON retained_actions(normalized,event);
'''


def project_event(workspace,event):
    db=workspace.db;seq=event['sequence'];kind=event['kind'];d=event['data']
    offset=int(workspace.meta('journal_offset') or '0');length=len((encoded(event)+'\n').encode())
    db.execute('INSERT INTO event_locations VALUES (?,?,?)',(seq,offset,length))
    db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',('journal_offset',str(offset+length)))
    if kind=='tool_failure':
        action=db.execute('SELECT * FROM actions WHERE result_event=?',(seq,)).fetchone()
        if action:
            args=json.loads(action['arguments'])
            summary=dict(operation_id=action['id'],tool=action['tool'],arguments=args,status=action['status'],result_event=seq,
                coverage='unknown; failed operation does not establish absence',failure={k:d.get(k) for k in ('code','stage','timed_out')},
                result_available=False,execution={'fresh_search':None})
            db.execute('INSERT INTO retained_actions VALUES (?,?,?,?)',(action['id'],signature(dict(name=action['tool'],arguments=args)),seq,encoded(summary)))
    if kind=='operation_progress':
        row=db.execute('SELECT summary FROM retained_actions WHERE id=?',(d['operation'],)).fetchone()
        if row:
            summary=json.loads(row[0]);summary['progress']={k:d.get(k) for k in ('state','reason','new_information','new_coverage','search_complete','continuation_available','exhausted')}
            db.execute('UPDATE retained_actions SET summary=? WHERE id=?',(encoded(summary),d['operation']))
    if kind=='tool_result':
        value=d['result'];aid=d.get('operation_id')
        if aid and db.execute('SELECT 1 FROM actions WHERE id=?',(aid,)).fetchone():
            args=d.get('effective_arguments',d.get('arguments',{}))
            coverage={k:value[k] for k in ('scope','coverage','content_search','object_search','limitations','next_offset','next_cursor','next_after','has_more','truncated','complete') if k in value}
            ids=sorted({r['evidence_id'] for r in [value,*value.get('records',[])] if isinstance(r,dict) and r.get('evidence_id')})
            summary=dict(operation_id=aid,tool=d['name'],arguments=args,evidence_ids=ids,coverage=coverage,
                execution=value.get('execution',{'fresh_search':True}),status=db.execute('SELECT status FROM actions WHERE id=?',(aid,)).fetchone()[0],result_event=seq,
                matches_returned=len(value['records']) if 'records' in value else None,
                result_available=True,
                limitation='Completed operation, not completed investigation; coverage is scoped, not universal absence.')
            db.execute('INSERT INTO retained_actions VALUES (?,?,?,?)',(aid,signature(dict(name=d['name'],arguments=args)),seq,encoded(summary)))
        for row in [value,*value.get('records',[])]:
            eid=row.get('evidence_id') if isinstance(row,dict) else None
            if not eid:continue
            for f in [*row.get('fields',[]),*row.get('original_fields',[])]:
                if 'value' not in f or isinstance(f['value'],(list,dict)) or f.get('truncated') or f.get('redacted'):continue
                pointer=f['field'];identity=signature([eid,pointer,f['value'],f.get('timestamp_meaning')])
                descriptor=dict(evidence_id=eid,field=pointer,value=f['value'],timestamp_meaning=f.get('timestamp_meaning'),
                    artifact=row.get('artifact'),provenance=row.get('provenance'),limitations=row.get('limitations',value.get('limitations',[])),
                    basis=f.get('basis','retained original field; interpretation not verified'),original_event=seq)
                db.execute('INSERT OR IGNORE INTO retained_values VALUES (?,?,?,?,?,?,?,NULL,0)',
                    (identity,eid,pointer,encoded(f['value']),f.get('timestamp_meaning'),encoded(descriptor),seq))
                db.execute('INSERT OR IGNORE INTO retained_origins VALUES (?,?)',(identity,seq))
    if kind=='provider_attempt':
        # Only existing exact-result exposure processing can set disclosed values.
        db.execute('UPDATE retained_values SET disclosed=1 WHERE EXISTS (SELECT 1 FROM retained_origins o JOIN field_exposures x ON x.origin=o.event AND x.eid=retained_values.eid AND x.pointer=retained_values.pointer WHERE o.id=retained_values.id AND x.event=?)',(seq,))
    if kind=='verified_observation' and d.get('verified') is True and 'value' in d:
        identity=signature([d['evidence_id'],d['field'],d['value'],d.get('timestamp_meaning')])
        # Historical value must already resolve to an actually dispatched original.
        row=db.execute('SELECT descriptor,verified FROM retained_values WHERE id=? AND disclosed=1',(identity,)).fetchone()
        if row and row['verified'] is None:
            descriptor=json.loads(row['descriptor'])
            descriptor['verification']={k:d[k] for k in ('basis','limitation','limitations') if k in d}
            db.execute('UPDATE retained_values SET verified=?,descriptor=? WHERE id=?',(seq,encoded(descriptor),identity))


def projection(workspace,objective,byte_limit,rotation=0,selected=None):
    """Indexed streams with relevance ordering and rotating ties, not first/last N."""
    db=workspace.db;tokens=list(dict.fromkeys(re.findall(r'[\w.-]{4,}',objective.lower())))[:16]
    binding=signature([workspace.meta('authorization'),workspace.meta('read_view')])
    state=dict(contract='investigative-state-v1',binding=binding,current_objective=objective,selected_evidence=selected,
        verified={'items':[]},original_observations={'items':[]},active_notes={'items':[]},completed_actions={'items':[]},
        chronology=[],omissions={},artifact_availability=json.loads(workspace.meta('artifact_availability') or '{}'),limitation='Historical journal-derived values, not fresh inspection. Notes are unverified; timestamp order is not causality. Memory never grants new verification authority. Use memory pages and show_evidence for further originals.')
    # Notes include hypotheses/open questions/primary objective; never evicted as
    # one disposable category. Material categories share capacity round-robin.
    def relevance(column):return '+'.join('CASE WHEN instr(lower('+column+'),?)>0 THEN 1 ELSE 0 END' for _ in tokens) or '0'
    counts=dict(verified=db.execute('SELECT count(*) FROM retained_values WHERE verified IS NOT NULL').fetchone()[0],
        original_observations=db.execute('SELECT count(*) FROM retained_values WHERE verified IS NULL AND disclosed=1').fetchone()[0],
        active_notes=db.execute("SELECT count(*) FROM notes n WHERE kind NOT IN ('instruction','interpretation') AND status NOT IN ('rejected','resolved') AND NOT EXISTS (SELECT 1 FROM notes x WHERE x.supersedes=n.id)").fetchone()[0],
        completed_actions=db.execute('SELECT count(*) FROM retained_actions').fetchone()[0])
    streams={}
    for category,condition in [('verified','verified IS NOT NULL'),('original_observations','verified IS NULL AND disclosed=1')]:
        streams[category]=iter(db.execute('SELECT * FROM retained_values WHERE '+condition+' ORDER BY (eid=?) DESC, ('+relevance('value || pointer')+') DESC, (origin+?) % ?,id',
            (selected or '',*tokens,rotation,max(1,int(workspace.meta('next'))))))
    streams['active_notes']=iter(db.execute("SELECT n.* FROM notes n WHERE kind NOT IN ('instruction','interpretation') AND status NOT IN ('rejected','resolved') AND NOT EXISTS (SELECT 1 FROM notes x WHERE x.supersedes=n.id) ORDER BY ("+relevance('text')+") DESC,(event+?) % ?,id",(*tokens,rotation,max(1,int(workspace.meta('next'))))))
    streams['completed_actions']=iter(db.execute('SELECT * FROM retained_actions ORDER BY ('+relevance('summary')+') DESC,(event+?) % ?,id',(*tokens,rotation,max(1,int(workspace.meta('next'))))))
    scanned={k:0 for k in streams};active=dict(streams);size=len(encoded(state).encode())
    # Scan ceiling limits CPU with pathological rows; omissions are explicit.
    while active and sum(scanned.values())<4096:
        for category,stream in list(active.items()):
            row=next(stream,None)
            if row is None:del active[category];continue
            scanned[category]+=1
            if category in ('verified','original_observations'):
                item={**json.loads(row['descriptor']),'observation_id':row['id'],'classification':'historical_verified_value' if row['verified'] is not None else 'historical_disclosed_original','verification_event':row['verified']}
            elif category=='active_notes':item=dict(note_id=row['id'],kind=row['kind'],text=row['text'],status=row['status'],details=json.loads(row['details']),unverified=True,event=row['event'])
            else:item=json.loads(row['summary'])
            added=len(encoded(item).encode())+1
            if size+added<=max(0,byte_limit-768):state[category]['items'].append(item);size+=added
    for category,total in counts.items():
        included=len(state[category]['items']);state[category].update(total=total,omitted=total-included)
        if included<total:state['omissions'][category]=dict(count=total-included,reason='projection_capacity_or_bounded_scan',recovery='memory verified/fields/notes/actions pages; show_evidence for fresh originals')
    # Preserve timestamp meaning; no cross-host causal/clock equivalence inferred.
    for item in state['verified']['items']:
        if item.get('timestamp_meaning') and isinstance(item['value'],str):
            state['chronology'].append(dict(observation_id=item['observation_id'],value=item['value'],meaning=item['timestamp_meaning']))
    state['chronology'].sort(key=lambda x:x['observation_id'])
    # A deterministic inventory, not a total temporal ordering across clocks.
    for row in state['chronology']:row['ordering']='not established across clock/timezone/semantic domains'
    if len(encoded(state).encode())>byte_limit:state['chronology']=[]
    diagnostic=dict(contract=state['contract'],available=counts,projected={k:len(state[k]['items']) for k in counts},
        omitted={k:counts[k]-len(state[k]['items']) for k in counts},verified_values_included=len(state['verified']['items']),
        projected_bytes=len(encoded(state).encode()),byte_limit=byte_limit,scanned=scanned,
        estimated_state_tokens=len(encoded(state).encode()),token_basis='conservative byte estimate; not provider count',
        unresolved_projected=sum(i['kind']=='open_question' or i['status']=='unresolved' or bool(i['details'].get('missing')) for i in state['active_notes']['items']),
        pending_projected=sum(i['status']=='partial' for i in state['completed_actions']['items']))
    return state,diagnostic


def retained_result(workspace,journal_path,name,args,scope,view):
    """Reuse exact searches only; fresh show/verify are never substituted."""
    from .progress import SEARCHES
    from forensic_assistant.investigation_ai.storage import DirectoryGuard,local_path
    from forensic_assistant.investigation_ai.transcript import digest
    if name not in SEARCHES:return None
    workspace.bound(scope,view)
    row=workspace.db.execute("SELECT r.*,e.offset,e.length,v.hash FROM retained_actions r JOIN event_locations e ON e.event=r.event JOIN events v ON v.sequence=r.event WHERE normalized=? AND v.kind='tool_result' ORDER BY r.event LIMIT 1",(signature(dict(name=name,arguments=args)),)).fetchone()
    if row is None:return None
    path=local_path(journal_path)
    if path.name!=workspace.meta('session'):raise ValueError('WORKSPACE_AUTHORITY_CHANGED')
    with DirectoryGuard(path):
        with local_path(path/'events.jsonl').open('rb') as stream:stream.seek(row['offset']);raw=stream.read(row['length'])
    value=json.loads(raw)
    if value['hash']!=row['hash'] or digest({k:v for k,v in value.items() if k!='hash'})!=row['hash']:raise ValueError('WORKSPACE_EVENT_HASH')
    data=value['data']
    if value['kind']!='tool_result' or data['name']!=name or data.get('effective_arguments',data['arguments'])!=args:raise ValueError('WORKSPACE_EVENT_CONFLICT')
    return dict(result=data['result'],original_operation=row['id'],original_event=row['event'],fresh_search=False,
        population_id=data.get('population_id'),reason='Exact arguments within unchanged authorized pinned read view; original coverage retained.')
