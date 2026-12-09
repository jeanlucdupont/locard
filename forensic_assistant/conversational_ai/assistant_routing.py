"""Bounded intent preparation, shared by production and diagnostic-only classification."""
from .assistant_intake import CLASSIFY,extract,direct,mapped,resolve_v2,IntakeError
from .assistant_io import infer
from forensic_assistant.investigation_ai.contracts import loads

# Exact conventional commands only. Free-format questions still use classification.
DIRECT={
 'what launched it':'parent_process','what started this process':'parent_process',
 'which process created it':'parent_process','what was its parent process':'parent_process','what was its parent':'parent_process',
 'what command line was recorded':'command_line','what arguments were supplied':'command_line',
 'show me more matching records':'matching_records','show more matching records':'matching_records',
 'show me all matching executions':'matching_records','/more':'matching_records',
 'show the original evidence':'inspect_original','show me the original evidence':'inspect_original',
 'what should i investigate next':'recommendations','available investigative actions':'recommendations',
 'did this process connect to the internet':'unsupported_network','did it create any files':'unsupported_files',
 'is there evidence that this process established persistence':'unsupported_persistence','is there evidence of persistence':'unsupported_persistence',
 'summarize our findings':'summary',
}

def empty(kind):
    return dict(contract='assistant-intent-v1',intent=kind,entities=[],evidence_id=None,time_reference='current_authorized_window',clarification='')

def classify(session,question,context,*,force_model=False):
    from .assistant import INTENTS,validate_intent
    fresh=extract(question)['items'];current=fresh
    if not current:
        current=[{**c,'origin':'prior_investigator_input'} for c in context.get('candidate_context',[])]
    ids=list(dict.fromkeys(context.get('evidence_ids',[])+([context['selected']] if context.get('selected') else [])))
    refs={session.workspace.display_reference(e):e for e in ids}
    from .assistant_files import semantic_question
    if not force_model and not semantic_question(question):
        from .assistant_objectives import route
        routed=route(question,fresh,session.scope,session.workspace)
        if routed:return routed
        if direct(question,fresh):
            value=empty('corroborate_incident');value['entities']=[mapped(fresh[0],session.scope)]
            return value,'direct_literal_request'
        key=question.strip().lower().rstrip('.?!')
        if key in DIRECT:return empty(DIRECT[key]),'direct_registered_question'
        # An explicit named population request must agree with the current search.
        if key.startswith('show me all matching executions of ') and len(fresh)==1:
            if any(e['value']==fresh[0]['value'] for e in context.get('entities',[])):
                return empty('matching_records'),'direct_registered_question'
    from .assistant_entities import historical
    history=historical(session,context)
    refs.update({v['evidence_ref']:v['evidence_id'] for v in history['items'] if v['evidence_ref']})
    session.event('assistant_historical_candidates',history)
    data=dict(historical_entities=history,selected_record_role='Context only; may differ from the intended historical subject',question=question,candidates=current,selected=session.workspace.display_reference(context.get('selected')),
        investigative_objective=context.get('investigative_objective'),previous_temporal_request=context.get('temporal_request'),pending_context_question=context.get('pending_context_question'),evidence_refs=list(refs),search_active=bool(context.get('search_id')),supported_intents=INTENTS,
        authorized={k:session.scope[k] for k in ('start','end','families','temporal_policy')})
    session.event('assistant_routing_context',data)
    raw=infer(session,'intent',CLASSIFY,data)
    try:value=loads(raw,max_bytes=8192)
    except (ValueError,TypeError):raise IntakeError('invalid_syntax','The classifier response could not be read. Select an action or clarify.') from None
    session.event('assistant_proposed_intent',dict(value=value))
    if type(value) is dict and value.get('contract')=='assistant-intent-v5':
        from .assistant_entities import resolve
        result=resolve(value,current,history,refs,session.scope,INTENTS,question)
        result['historical_candidate_count']=len(history['items'])
        return result,'model_proposal'
    if type(value) is dict and value.get('contract') in ('assistant-intent-v3','assistant-intent-v4'):
        from .assistant_temporal import resolve_proposal
        return resolve_proposal(value,current,refs,session.scope,INTENTS,question),'model_proposal'
    if type(value) is dict and value.get('contract')=='assistant-intent-v1':
        try:result=validate_intent(value,question,context,session.scope)
        except (ValueError,TypeError):raise IntakeError('invalid_structure','The legacy classification was invalid.') from None
        if result['intent']!='corroborate_incident' or result['entities']:return result,'model_proposal'
        value=dict(contract='assistant-intent-v2',intent='corroborate_incident',candidate_ids=[],evidence_ref=None,clarification=None)
    return resolve_v2(value,current,refs,session.scope,INTENTS),'model_proposal'

def compatible(question,intent,context,origin):
    """A retained candidate is not a new search instruction. No general prose entailment claim."""
    if origin!='model_proposal':return
    import re
    explicit='mft' if re.search(r'\b(filesystem|file system|mft)\b',question,re.I) else 'browser' if re.search(r'\bbrowser\b',question,re.I) else 'prefetch' if re.search(r'\bprefetch\b',question,re.I) else None
    if explicit and intent['intent']=='matching_records' and (not context.get('entities') or any(e['artifact']!=explicit for e in context['entities'])):
        raise IntakeError('incompatible_artifact_constraint','The proposed continuation does not match the requested artifact family. No unrelated continuation was executed.')
    if explicit and intent.get('entities') and any(e['artifact']!=explicit for e in intent['entities']):
        raise IntakeError('incompatible_artifact_constraint','The proposed service discarded the explicit artifact constraint. No substitute operation was executed.')
    fresh=extract(question)['items']
    previous={e['value'] for e in context.get('entities',[])}
    new=[c for c in fresh if c['value'] not in previous]
    if new and intent['intent']=='matching_records':
        raise IntakeError('ambiguous_candidate','Continuation belongs to the active search. Search for the different indicator explicitly first.')
    record_services=('process_timing','command_line','parent_process','activity_before','activity_after','inspect_original','interpret_evidence')
    if intent['intent']=='interpret_evidence' and intent.get('evidence_ids') and intent.get('validated_explicit_entities')==[v['value'] for v in fresh]:return
    if new and context.get('search_id') and intent['intent'] in record_services:
        if not intent['entities'] or intent['evidence_id'] is not None:
            raise IntakeError('ambiguous_candidate','This question identifies a different entity. Search for it explicitly before using the previous selected record.')
    if intent['intent']!='corroborate_incident' or not context.get('search_id'):return
    if fresh and any(c['value'] not in previous for c in fresh):return
    raise IntakeError('unrelated_search_proposal','The proposed search repeats the active search without a confirmed new objective. Your selection is preserved. Use /more, a displayed action, or an explicit "Search for the process ..." command.')
