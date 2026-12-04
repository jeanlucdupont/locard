"""Bounded cloud presentation; full original results stay in the journal."""
import json
from copy import deepcopy
from .resources import cloud_measure
from .workspace import signature


def encoded(value):return json.dumps(value,ensure_ascii=True,separators=(',',':'),allow_nan=False)


def reduce_result(message,call):
    """Omit a whole original payload, never silently truncate its values.

    No fields/values in this reference-only projection acquire verification
    authority. Retained small result messages remain byte-for-byte unchanged.
    """
    try:value=json.loads(message['content'])
    except (ValueError,KeyError,TypeError):return message
    if not isinstance(value,dict) or 'error' in value or value.get('presentation')=='omitted_original_result':return message
    ids=sorted({r['evidence_id'] for r in [value,*value.get('records',[])] if isinstance(r,dict) and isinstance(r.get('evidence_id'),str)})
    projection=dict(presentation='omitted_original_result',original_result_digest=signature(value),
        original_result_bytes=len(message['content'].encode()),records=[dict(evidence_id=eid) for eid in ids[:20]],omitted_evidence_id_count=max(0,len(ids)-20),
        query=call.get('function',{}),next_offset=value.get('next_offset'),
        coverage='Original coverage and qualifications are omitted, not complete; retrieve memory actions for this query.',
        recovery='Use memory actions/evidence then show_evidence with small pages. Full original result remains in journal; these references are not examined fields or verification authority.')
    result={**message,'content':encoded(projection)}
    return result if len(encoded(result))<len(encoded(message)) else message


def build(model,limits,prefix,first,blocks,tools):
    selected=deepcopy(blocks);omitted=0;reductions=[]
    def assess():
        messages=[*prefix,*first,*[m for b in selected for m in b]]
        return messages,cloud_measure(model,limits,messages,tools)
    messages,result=assess()
    original_bytes=result['request_bytes']
    removed=[]
    while not result['fits'] and len(selected)>1:
        removed.append(selected.pop(0));omitted+=1;messages,result=assess()
    if not result['fits'] and selected:
        block=selected[-1]
        calls={c['id']:c for m in block for c in m.get('tool_calls',[])}
        for index in sorted((i for i,m in enumerate(block) if m.get('role')=='tool'),key=lambda i:-len(encoded(block[i]))):
            old=block[index];new=reduce_result(old,calls.get(old.get('tool_call_id'),{}))
            if new==old:continue
            block[index]=new;reductions.append(dict(tool_call_id=old['tool_call_id'],original_bytes=len(old['content'].encode()),represented_bytes=len(new['content'].encode())))
            messages,result=assess()
            if result['fits']:break
    # Recover complete preliminary briefing preferentially when spare capacity
    # permits. No reconstruction from an AI summary or fabricated tool call.
    for prior in reversed(removed):
        if not any(m.get('role')=='user' and m.get('content','').startswith('LOCARD PRELIMINARY BRIEFING') for m in prior):continue
        selected.insert(0,prior)
        trial,trial_result=assess()
        if trial_result['fits']:messages,result=trial,trial_result;omitted-=1
        else:selected.pop(0)
        break
    mandatory=cloud_measure(model,limits,[*prefix,*first],tools)
    result.update(untrimmed_request_bytes=original_bytes,mandatory_envelope_bytes=mandatory['request_bytes'],workspace_bytes=sum(len(m.get('content','').encode()) for m in prefix[1:]),
        latest_exchange_bytes=len(encoded(blocks[-1]).encode()) if blocks else 0,
        history_retained=len(selected),history_omitted=omitted,result_reductions=reductions,
        blocking_component=None if result['fits'] else 'mandatory_envelope' if not mandatory['fits'] else 'latest_required_exchange')
    return messages,selected,result
