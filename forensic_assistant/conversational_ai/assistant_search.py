"""Journal-owned search cursors; existing worker remains the only query authority."""
import json
from copy import deepcopy
from .assistant_io import operation

def begin(session,context,brief):
    sid='search-'+str(session.journal.count)
    cursors=[]
    # All current preparation searches, including metadata omitted from a small
    # briefing. SQL scope is the current intake frontier, never previous searches.
    frontier=session.workspace.db.execute("SELECT MAX(sequence) FROM events WHERE kind='preliminary_intake'").fetchone()[0]
    rows=session.workspace.db.execute("SELECT id,arguments,coverage FROM actions WHERE sequence>? AND tool='search_evidence' AND status IN ('completed','partial') ORDER BY sequence",(frontier,))
    for row in rows:
        args=json.loads(row['arguments'])
        recorded=json.loads(row['coverage'])
        found=[r[0] for r in session.workspace.db.execute('SELECT eid FROM action_evidence WHERE action=? ORDER BY eid',(row['id'],))]
        shown={p['evidence_id'] for p in brief['original_pages']}
        cursors.append(dict(arguments=args,next_offset=recorded.get('next_offset'),pending=[eid for eid in found if eid not in shown]))
    context['search_id']=sid;context['search_cursors']=cursors
    context['search_population']=[p['evidence_id'] for p in brief['original_pages']]
    session.event('assistant_search_page',dict(search_id=sid,indicators=context['entities'],initial=True,
        evidence_ids=context['search_population'],coverage=brief['searches'],more=more(context)))

def more(context):return any(c.get('pending') or c.get('next_offset') is not None for c in context.get('search_cursors',[]))

def continuation(assistant,context):
    s=assistant.session
    if not context.get('search_id'):
        return assistant.result('matching_records','not_assessable',answer_text='No active indicator search. Run an explicit search first.')
    if not more(context):
        return assistant.result('matching_records','continuation_exhausted',answer_text='No further pages are available for this retained search. Recorded coverage limitations still apply.',more_available=False)
    cursors=deepcopy(context['search_cursors']);pages=[];coverage=[];failed=False;retrieved=0
    # One bounded original search page per action. More actions have no cumulative quota.
    for cursor in cursors:
        pending=cursor['pending']
        if not pending and cursor['next_offset'] is not None:
            args={**cursor['arguments'],'offset':cursor['next_offset']}
            value=operation(s,'search_evidence',args)
            coverage.append({k:v for k,v in value.items() if k!='records'})
            if value.get('operation_failed'):failed=True;break
            nxt=value.get('next_offset')
            if nxt is not None and (type(nxt) is not int or nxt<=args['offset']):
                failed=True;break
            cursor['next_offset']=nxt
            retrieved+=len(value.get('records',[]))
            pending.extend(r['evidence_id'] for r in value.get('records',[]))
        while pending and len(pages)<3:
            eid=pending[0]
            if s.workspace.db.execute('SELECT 1 FROM assistant_search_seen WHERE search_id=? AND eid=?',(context['search_id'],eid)).fetchone():pending.pop(0);continue
            page=operation(s,'preliminary_original',dict(evidence_id=eid,limit=12))
            if page.get('operation_failed'):failed=True;break
            pending.pop(0)
            if page.get('evidence_id'):pages.append(page)
        if pages or failed:break
    context['search_cursors']=cursors
    context['search_population']=[p['evidence_id'] for p in pages] or context.get('search_population',[])
    s.event('assistant_search_page',dict(search_id=context['search_id'],indicators=context['entities'],initial=False,
        evidence_ids=[p['evidence_id'] for p in pages],coverage=coverage,more=more(context),failed=failed))
    # Persist consumed cursors before rendering; a subsequent presentation failure cannot restart page one.
    assistant.save(context)
    return assistant.result('matching_records','search_failed' if failed else 'recorded_observations',observations=pages,
        indicators=context['entities'],coverage=coverage,more_available=more(context),
        search_counts=dict(retrieved=retrieved,displayed=len(pages),hydrated=len(pages),total_matches=None,ai_disclosed_by_service=0),
        limitations=['At most three originals per continuation. Total matching population is unknown; no additional count query. Exhausted pagination is not proof of absence outside recorded search coverage. No originals sent to AI by this service.'])

def recommendations(assistant,context):
    available=json.loads(assistant.session.workspace.meta('artifact_availability') or '{}')
    choices=['Review the recorded times and command lines.'] if context.get('evidence_ids') or context.get('selected') else ['Supply an explicit indicator, or request exploratory discovery.']
    if context.get('selected'):choices+=['Inspect recorded parent identity; missing identity does not prove no parent existed.','Inspect nearby recorded activity using the selected timestamp.']
    if more(context):choices.insert(0,'Request /more to examine additional matching originals.')
    return assistant.result('recommendations','opportunities',recommendations=dict(executable=choices[:4],
        additional_evidence=['If parent identity or effects are missing, obtain relevant process-creation or activity telemetry before attributing them.'],
        unsupported=['Comprehensive process-specific network, file-creation and persistence attribution are not implemented.']),availability=available,
        limitations=['Recommendations are opportunities, not findings, authorization or automatically executed actions.'])
