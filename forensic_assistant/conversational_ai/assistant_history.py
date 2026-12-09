"""Selective journal-derived reference resolution; memory never authorizes evidence."""
import json
import re
from .assistant_intake import extract


def candidates(session,question,*,subjects=(),presented=False):
    """Query existing indexed EID relations, returning only one bounded choice page.

    Descriptors come from retained original values, never historical model prose.
    Five results indicate overflow of the existing four-record answer capacity.
    """
    session.workspace.bound(session.scope,session.view)
    where=[];params=[];text=question.casefold()
    def original(pointer,values):
        where.append('EXISTS (SELECT 1 FROM retained_values v WHERE v.eid=e.eid AND v.pointer=? AND json_extract(v.value,\'$\') IN ('+','.join('?' for _ in values)+'))')
        params.extend([pointer,*values])
    if presented:where.append('EXISTS (SELECT 1 FROM assistant_findings f WHERE f.eid=e.eid)')
    if re.search(r'\b(block(?:ed|ing)?|alert|defender|security.control)\b',text):
        from forensic_assistant.detections.discovery import DEFENDER,DEFENDER_CHANNEL,DEFENDER_EVENTS
        original('/provider',[DEFENDER]);original('/channel',[DEFENDER_CHANNEL])
        if re.search(r'\bblock(?:ed|ing)?\b',text):
            original('/event_id',[k for k,v in DEFENDER_EVENTS.items() if 'block' in v[0]])
    elif re.search(r'\bdownloads?\b',text):where.append("e.artifact='browser'")
    elif re.search(r'\bfile\b',text):where.append("e.artifact='mft'")
    terms=list(dict.fromkeys(subjects or [c['value'] for c in extract(question)['items'] if c['type'] in ('executable','filename','path','url')]))
    if not terms and re.search(r'\bpowershell\b',text):terms=['powershell','pwsh']
    if terms:
        where.append('EXISTS (SELECT 1 FROM retained_values v WHERE v.eid=e.eid AND ('+' OR '.join("instr(lower(CAST(json_extract(v.value,'$') AS TEXT)),?)>0" for _ in terms)+'))')
        params.extend(t.casefold() for t in terms)
    # No unqualified history dump for a subject-free focused search.
    if not where:return []
    rows=session.workspace.db.execute('SELECT e.eid,e.artifact,e.disclosure FROM evidence e WHERE '+' AND '.join(where)+" ORDER BY EXISTS (SELECT 1 FROM action_evidence ae JOIN actions a ON a.id=ae.action WHERE ae.eid=e.eid AND a.tool='discover_security_signals') DESC,e.eid LIMIT 5",params)
    return [dict(evidence_id=r['eid'],artifact=r['artifact'],disclosure=r['disclosure'],alias=session.workspace.display_reference(r['eid'])) for r in rows]


def choices(session,rows):
    result=[]
    for row in rows[:4]:
        details=[]
        for value in session.workspace.db.execute("SELECT pointer,value FROM retained_values WHERE eid=? AND (pointer IN ('/timestamp_utc','/process_name','/provider') OR pointer LIKE '/timestamps/%/timestamp_utc') ORDER BY pointer,value LIMIT 4",(row['evidence_id'],)):
            details.append(str(json.loads(value['value']))[:160])
        result.append({**row,'description':' | '.join(dict.fromkeys(details)) or row['artifact']+' retained observation'})
    return result


def resolve(session,question,context):
    from .assistant_files import semantic_question
    if semantic_question(question) and not question.casefold().startswith(('explain the earlier','tell me more','tell me about')):return None
    text=question.casefold()
    # Keep existing explicit inspection requests and two registered question shapes.
    # Other interrogatives require semantic classification of their complete goal.
    if re.match(r'\s*(?:what|which|when|did|does|was|is|can|could)\b',text):
        if not re.fullmatch(r'\s*did this process run again[.?]?\s*',text) and not re.fullmatch(r'\s*what was the (?:recorded )?command in that [^.!?]+[.?]?\s*',text):return None
    from .assistant_routing import DIRECT
    if question.strip().lower().rstrip('.?!') in DIRECT:return None
    if not re.search(r'\b(earlier|previous(?:ly)?|before|that(?!\s+(?:this|the|an?|it|we|you|they)\b)|those|return|again|you (?:found|identified))\b',text):return None
    if not (re.search(r'\b(tell|explain|details?|more|return|compare|inspect|examine)\b',text) or re.match(r'\s*(what|which|when|did|does|was|is|can|could)\b',text)):return None
    # A request to run a new literal search stays on the zero-inference route.
    if re.match(r'\s*(search|find|list|retrieve)\b',text):return None
    rows=candidates(session,question,presented=True)
    refs=list(dict.fromkeys(re.findall(r'\bE\d+\b',question,re.I)))
    if refs:
        rows=[]
        for ref in refs[:5]:
            eid=session.workspace.resolve_reference(ref.upper())
            row=session.workspace.db.execute('SELECT eid,artifact,disclosure FROM evidence WHERE eid=?',(eid,)).fetchone()
            if row:rows.append(dict(evidence_id=eid,artifact=row['artifact'],disclosure=row['disclosure'],alias=session.workspace.display_reference(eid)))
        if len(rows)!=len(refs):return dict(outcome='unresolved',choices=[],more=False)
    qualified=bool(refs or re.search(r'\b(block(?:ed|ing)?|alert|defender|download|file|powershell)\b',text) or extract(question)['items'])
    if not qualified and context.get('selected'):
        rows=[dict(evidence_id=context['selected'],alias=session.workspace.display_reference(context['selected']),artifact='selected',disclosure='inspect_current_request')]
    if len(rows)!=1:return dict(outcome='ambiguous' if rows else 'unresolved',choices=choices(session,rows),more=len(rows)>4)
    if re.search(r'\brun again\b',text):
        values=session.workspace.db.execute("SELECT DISTINCT value FROM retained_values WHERE eid=? AND pointer IN ('/process_name','/executable') ORDER BY value LIMIT 2",(rows[0]['evidence_id'],)).fetchall()
        subjects=[json.loads(v[0]) for v in values if isinstance(json.loads(v[0]),str) and json.loads(v[0])]
        if len(subjects)!=1:return dict(outcome='unresolved',choices=choices(session,rows),more=False)
        from .assistant_objectives import route
        literal='Find all recorded executions of '+subjects[0]
        routed=route(literal,extract(literal)['items'],session.scope,session.workspace)
        if not routed:return dict(outcome='unresolved',choices=choices(session,rows),more=False)
        return dict(outcome='resolved',service='corroborate_incident',evidence_id=rows[0]['evidence_id'],entities=routed[0]['entities'],prior_disclosure=rows[0]['disclosure'])
    service='command_line' if re.search(r'\bcommand\b',text) else 'activity_before' if re.search(r'\bwhat happened before\b',text) else 'interpret_evidence'
    return dict(outcome='resolved',service=service,evidence_id=rows[0]['evidence_id'],prior_disclosure=rows[0]['disclosure'],
                comparison=context.get('selected') if ('compare' in text or ('before' in text and 'download' in text)) and context.get('selected')!=rows[0]['evidence_id'] else None)


def prior_context(session,pages):
    """Bounded, explicitly unverified prose related to current original EIDs only."""
    ids=list(dict.fromkeys(p['evidence_id'] for p in pages));notes=[];used=0
    if not ids:return notes
    rows=session.workspace.db.execute("SELECT kind,value FROM assistant_summary_notes WHERE kind IN ('interpretation','unresolved','limitation') AND ("+' OR '.join('instr(value,?)>0' for _ in ids)+") ORDER BY first_event,digest LIMIT 4",ids)
    for row in rows:
        size=len(row['value'].encode())
        if used+size>2048:continue
        notes.append(dict(kind=row['kind'],text=json.loads(row['value']),authority='Unverified historical context; not evidence or current disclosure'));used+=size
    return notes


def relevant(session,indicators):
    subjects=list(dict.fromkeys(i['value'] for i in indicators if i['type'] in ('process_exact','process','evtx_text','object_basename','path','url')))
    return candidates(session,'',subjects=subjects) if subjects else []
