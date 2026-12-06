"""Provider-free journal continuity analysis; no case or workspace mutation."""
import argparse,json,sys,statistics
from collections import Counter
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from forensic_assistant.conversational_ai.workspace import events,signature

def distribution(values):
    return dict(count=len(values),minimum=min(values),median=statistics.median(values),maximum=max(values),mean=statistics.mean(values)) if values else None

def observations(value,eid=None):
    if isinstance(value,list):
        for item in value:yield from observations(item,eid)
    elif isinstance(value,dict):
        eid=value.get('evidence_id',value.get('eid',eid));pointer=value.get('field',value.get('pointer'))
        if eid and isinstance(pointer,str):yield (eid,pointer),signature([eid,pointer,value['value']]) if 'value' in value else None
        for key,item in value.items():
            if key not in ('value','arguments','query'):yield from observations(item,eid)

def represented(messages):
    result={};reference=set();categories={}
    for message in messages:
        role=message.get('role');text=message.get('content','')
        if not isinstance(text,str):continue
        origin=None;payload=None
        if role=='tool':
            try:payload=json.loads(text);origin='retained_tool_result'
            except ValueError:continue
            if isinstance(payload,dict) and payload.get('contract')=='investigative-memory-v1':origin='explicit_memory_result'
        elif role=='user' and text.startswith('LOCARD ASSISTANT ORIGINALS'):
            try:payload=json.loads(text.split(': ',1)[1]);origin='direct_original_disclosure'
            except (ValueError,IndexError):continue
        elif role=='user' and text.startswith(('LOCAL NOTEBOOK CONTEXT','HISTORICAL INVESTIGATIVE STATE')):
            try:payload=json.loads(text.split(': ',1)[1]);origin='automatic_state'
            except (ValueError,IndexError):continue
            for key in ('verified','active_notes','unresolved_questions','pending_searches','original_observations','completed_actions'):
                part=payload.get(key)
                categories[key]=dict(present=part is not None,items=len(part.get('items',[])) if isinstance(part,dict) else None,
                    values=sum('value' in item for item in part.get('items',[]) if isinstance(item,dict)) if isinstance(part,dict) else None)
            if payload.get('contract')=='investigative-state-v1':
                notes=payload.get('active_notes',{}).get('items',[])
                actions=payload.get('completed_actions',{}).get('items',[])
                categories['unresolved_questions']=dict(present='active_notes' in payload,representation='within_active_notes',
                    items=sum(n.get('kind')=='open_question' or n.get('status')=='unresolved' for n in notes),values=0)
                categories['pending_searches']=dict(present='completed_actions' in payload,representation='within_completed_actions',
                    items=sum(a.get('status')=='partial' for a in actions),values=0)
        if payload is None:continue
        for pair,digest in observations(payload):
            reference.add(pair)
            if digest:result.setdefault(digest,origin)
    return result,reference,categories

def analyze(path,private=False):
    counts=Counter();finishes=Counter();repeats=Counter();queries=Counter();verified={};duplicates=0
    sizes=[];tokens=[];capacities=[];requests=[];correlations=[];prior={};last_pause=None;terminal=None
    usage={k:[] for k in ('prompt_tokens','cached_input_tokens','completion_tokens','reasoning_tokens')}
    progress=Counter();execution=None;final_in_turn=None;assessment_in_turn=None
    for event in events(path):
        kind=event['kind'];data=event['data'];counts[kind]+=1
        if kind=='analyst_message':execution='started';final_in_turn=False;assessment_in_turn=False
        if kind=='operation_progress':progress[data.get('state','unknown')]+=1
        if kind=='completion_assessment':assessment_in_turn=True
        if kind=='turn_complete':execution='answer_returned_not_forensic_completion'
        if kind in ('paused','failure'):execution=kind
        if kind=='context_candidate':capacities.append({k:data.get(k) for k in ('request_bytes','input_tokens','method','history_retained','history_omitted','reason')})
        if kind=='provider_attempt':
            supplied,refs,categories=represented(data.get('messages',[]));prior={}
            for key,item in verified.items():
                prior[key]=supplied.get(key,'reference_only' if (item['evidence_id'],item['field']) in refs else 'not_found_in_inspected_messages')
            size=len(json.dumps(data.get('messages',[]),ensure_ascii=True).encode());sizes.append(size)
            requests.append(dict(sequence=event['sequence'],message_bytes=size,projection_categories=categories,
                prior_verified_representation=dict(Counter(prior.values()))))
        if kind=='provider_response':
            finishes[data.get('finish_reason','unknown')]+=1
            if data.get('finish_reason')=='stop':final_in_turn=True
            for key in usage:
                if type(data.get('usage',{}).get(key)) is int:usage[key].append(data['usage'][key])
            amount=data.get('usage',{}).get('prompt_tokens')
            if type(amount) is int:tokens.append(amount)
        if kind=='tool_attempt':
            key=signature([data['name'],data['arguments']]);queries[key]+=1
            if queries[key]>1:
                repeats[data['name']]+=1
                observation=None
                if data['name']=='verify_observation':
                    try:observation=signature([data['arguments']['evidence_id'],data['arguments']['field'],json.loads(data['arguments']['value_json'])])
                    except (KeyError,ValueError):pass
                correlations.append(dict(event=event['sequence'],tool=data['name'],query_digest=key,
                    observation_representation=prior.get(observation,'unknown_or_not_previously_established') if observation else 'not_an_original_verification',
                    limitation='Prepared-message presence, not model attention or causal explanation.'))
        if kind=='verified_observation' and 'value' in data:
            key=signature([data['evidence_id'],data['field'],data['value']]);duplicates+=int(key in verified);verified[key]=data
        if kind=='paused':last_pause=data.get('reason')
        if kind=='terminal':terminal={k:data.get(k) for k in ('termination','cleanup_confirmed','read_view_confirmed')}
    report=dict(integrity='journal/manifest chain validated',request_message_bytes=distribution(sizes),reported_input_tokens=distribution(tokens),
        capacity_decisions=capacities,requests=requests,finish_reasons=dict(finishes),distinct_verified=len(verified),duplicate_verifications=duplicates,
        exact_repetitions_by_tool=dict(repeats),repeat_correlations=correlations,event_counts=dict(counts),last_pause=last_pause,terminal=terminal,
        reported_usage_distributions={k:distribution(v) for k,v in usage.items()},progress_states=dict(progress),
        investigation_outcome=dict(last_execution=execution,final_response_in_last_turn=final_in_turn,completion_assessment_in_last_turn=assessment_in_turn,
            forensic_completion='not established by this diagnostic'),
        limitations=['Application prepared messages are not exact provider HTTP bytes. Hash-chain integrity does not prove forensic entailment.',
                    'Unknown representations are not evidence of absence. Private original values are excluded by default.',
                    'Operational counts are not reasoning-quality scores. Historical telemetry may be absent.'])
    if private:report['private_verified_observations']=list(verified.values())
    return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('transcript',type=Path)
    parser.add_argument('--private-details',action='store_true',help='Explicitly include sensitive historical verified values in output')
    args=parser.parse_args();print(json.dumps(analyze(args.transcript,args.private_details),indent=2))
