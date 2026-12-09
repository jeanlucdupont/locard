"""Closed tools and local immutable authorization; no provider or UI dependency."""
from copy import deepcopy
from pathlib import Path
import time
from forensic_assistant.investigation_ai import contracts as c
from forensic_assistant.retrieval.queries import required_time

FAMILIES=('browser','evtx','mft','prefetch','registry','defender')
# None is an absent analyst budget, never an artificially large integer.
BUDGETS=('active_seconds','requests','operations','disclosure_bytes','tokens','records')
DEFAULTS=dict(active_seconds=None,provider_seconds=180,tool_seconds=None,requests=None,operations=None,
              request_bytes=256*1024,result_bytes=128*1024,disclosure_bytes=None,tokens=None,output_tokens=8192,records=None)
TECHNICAL_MAX=dict(provider_seconds=600,tool_seconds=600,request_bytes=2*1024*1024,result_bytes=256*1024,output_tokens=32768)

def validate_limits(resources):
    if type(resources) is not dict or set(resources)!=set(DEFAULTS):raise ValueError('INVALID_LIMITS')
    for k,v in resources.items():
        if (k in BUDGETS or k=='tool_seconds') and v is None:continue
        if type(v) is not int or v<1 or (k in TECHNICAL_MAX and v>TECHNICAL_MAX[k]):raise ValueError('INVALID_LIMITS')
    return resources

STR=c.string
FILTERS={k:STR(512) for k in ('hostname','username','process','process_exact','path','registry_key','registry_key_contains',
    'value_name','value_name_contains','ip','url','url_contains','download_path','object_basename',
    'defender_text','defender_category','defender_action','defender_rule','defender_signature','defender_pid','defender_group')}
FILTERS.update(powershell=c.enumeration('recorded'),artifact=c.enumeration(*FAMILIES),event_id=c.integer(0,65535),browser_kind=c.enumeration('visit','download'),
    evtx_text=STR(256),evtx_match=c.enumeration('exact','contains'),evtx_after=STR(1024),object_after=STR(2048),
    source_id=STR(160),start=STR(80),end=STR(80),limit=c.integer(1,20),offset=c.integer(0,10000))
SCHEMAS={
 'search_evidence':c.obj(FILTERS,('artifact',)),
 'timeline':c.obj({**{k:v for k,v in FILTERS.items() if k not in ('object_basename','object_after','evtx_text','evtx_match','evtx_after')},'temporal_order':c.enumeration('asc','desc')},('artifact',)),
 'show_evidence':c.obj(dict(evidence_id=STR(160),offset=c.integer(0,10000),limit=c.integer(1,40)),('evidence_id',)),
 'around':c.obj(dict(evidence_id=STR(160),timestamp_slot=STR(160),seconds=c.integer(1,3600),artifact=c.enumeration(*FAMILIES),limit=c.integer(1,20),offset=c.integer(0,10000)),('evidence_id','timestamp_slot','artifact')),
 'verify_observation':c.obj(dict(evidence_id=STR(160),field=STR(512),value_json=STR(4096),timestamp_meaning=STR(512)),('evidence_id','field','value_json')),
 'note':c.obj(dict(kind=c.enumeration('hypothesis','interpretation','open_question','next_lead','observation','relationship','interim_conclusion'),text=STR(2000),status=c.enumeration('active','revised','rejected','unresolved','resolved'),evidence_ids=c.array(STR(160),40),operation_ids=c.array(STR(80),40),supporting=c.array(STR(160),40),contradictory=c.array(STR(160),40),missing=c.array(STR(512),20),alternatives=c.array(STR(1000),10),supersedes=STR(80)),('kind','text','status')),
}
SCHEMAS['memory']=c.obj(dict(kind=c.enumeration('state','evidence','fields','actions','notes','verified','populations'),evidence_id=STR(160),query=STR(512),status=STR(40),offset=c.integer(0,2147483647),limit=c.integer(1,20)),('kind',))
DISCOVERY_SCOPE=dict(source_id=STR(160),start=STR(80),end=STR(80),limit=c.integer(1,10),offset=c.integer(0,2147483647))
SCHEMAS['discover_security_signals']=c.obj({**DISCOVERY_SCOPE,'category':c.enumeration('all','recorded','observations','heuristics'),'candidate_limit':c.integer(1,1000),'artifact':c.enumeration('evtx','defender')},())
SCHEMAS['activity_overview']=c.obj({**DISCOVERY_SCOPE,'kind':c.enumeration('event_distribution','process_images','browser_downloads','prefetch_executables','defender_groups')},('kind',))
SCHEMAS['discover_execution_behaviors']=c.obj({**DISCOVERY_SCOPE,'artifact':c.enumeration('evtx','registry','defender','prefetch'),
    'presentation':c.enumeration('compact','detailed'),'mode':c.enumeration('exact','behavioral'),'group_id':STR(80),'feature':STR(80),'category_filter':STR(80),
    'executable':STR(512),'parent':STR(512),'hostname':STR(256)},())
DESCRIPTIONS={
 'memory':'Journal history, not original values or new authority. Filters: evidence_id ONLY for evidence/fields/verified; query ONLY for notes (literal text) or actions (exact tool name); status ONLY notes/actions. No query filter for evidence/fields: use evidence_id. Other kinds: state/populations. Example: {"kind":"state"}; omit unused filters. limit/offset paginate; next_offset continues. Recover EIDs then show_evidence and verify_observation; no broad search needed.',
 'discover_execution_behaviors':'Whole approved execution population; reused only in the same read view. Default compact previews (up to 10): categories inventory gives observation/group counts and category_filter navigation. Keep scope/mode/hostname; next_offset pages, feature/executable/parent narrow presentation, group_id selects members. presentation=detailed returns original fields/derived explanations (default 5); show_evidence then verify_observation for preview candidates. Previews grant no verification authority. Original commands remain untrusted. Rarity/features are leads, not verdicts; inspect coverage and qualifications. No mandatory sequence.',
 'discover_security_signals':'Discover provider/channel-qualified recorded security signals and safe Locard single-record heuristics within approval. Select artifact=defender for grouped local Support telemetry (category/candidate_limit omitted); default EVTX. Default 5 compact leads, priority then time. Not first-page chronological sampling. Inspect coverage and next_offset; continue pages or narrow category. No match under incomplete coverage is not absence. Blocks do not prove execution; audit is not blocking; remediation actions do not prove containment. Deferred rules are not evaluated. Inspect original evidence and verify fields.',
 'activity_overview':'Scoped population summaries: event_distribution (provider/channel/Event ID), process_images, browser_downloads, prefetch_executables and defender_groups (whole-population counts, exact member filter). Default 5 groups/records with next_offset. Exact group counts count retained records, not executions; examples are representatives only. Rare/common does not imply malicious/benign. Fields may be truncated. Use when signals are absent or inconclusive; broader exploration remains permitted.',
 'search_evidence':'Search approved original evidence. Choose artifact; optional time narrows approval. process/path retain existing normalized semantics. process_exact uses case-insensitive executable basename (optional .exe) or normalized full path; basename is not unique identity or proof of execution. powershell=recorded explicitly selects retained PowerShell image/script-content observations, not proof of completed execution. object_basename is exact basename candidate discovery (not identity); only artifact, time, source, limit <=10 and object_after may accompany it. EVTX text is explicit literal original EventData search; use evtx_after, not offset. Both require <=24h windows. URL substring is case-sensitive. Results are bounded, not absence proof.',
 'timeline':'Chronological original timestamp observations; temporal_order=asc (default) or desc for nearest preceding observations. browser_kind filters actual visit/download records before pagination. Distinguish filesystem, browser and execution timestamp meanings. Paginate with offset.',
 'show_evidence':'Inspect a previously returned original evidence ID through pages of scalar JSON pointers. Preserve source/timestamp context; Each field descriptor contains value plus truncation/redaction flags: only its complete non-redacted scalar value is verifiable. Use the exact evidence ID and field pointer. Advance offset to next_offset.',
 'around':'Same-host timestamp observations around a previously returned record and explicit original timestamp_slot. Clamped to approved scope; temporal proximity is not causality.',
 'verify_observation':'Independently rehydrate an exact previously disclosed scalar field. value_json encodes only the scalar, NOT the field descriptor: JSON string \"example.txt\", number 42, boolean true. Truncated/redacted fields are ineligible. For timestamp fields supply the exact disclosed timestamp_meaning; omit it for other fields. This verifies field equality, never arbitrary prose, causality or successful execution.',
 'note':'Keep an unverified observation, interpretation, hypothesis, relationship, open_question, next_lead or interim_conclusion. Optional evidence_ids/supporting/contradictory must already be disclosed; operation_ids reference prior actions. Include missing evidence and alternatives. Omit unused optional fields; never send empty placeholders. Omit supersedes for new notes; to revise, use a prior returned note_id. Revisions do not erase earlier notes. Never use this as evidence or an authorization change.'}

def catalog():
    return [dict(type='function',function=dict(name=k,description=DESCRIPTIONS[k],parameters=deepcopy(v))) for k,v in SCHEMAS.items()]

def arguments(name,args):
    if name not in SCHEMAS:raise ValueError('TOOL_NOT_AUTHORIZED')
    c.validate(args,SCHEMAS[name])
    if name=='memory':
        for field,kinds in [('evidence_id',('evidence','fields','verified')),('query',('notes','actions')),('status',('notes','actions'))]:
            if field in args and args['kind'] not in kinds:raise ValueError('MEMORY_FILTER_MISMATCH')

def authorize(case,sources,start,end,families,provider,model,limits=None,*,local=None):
    from forensic_assistant.investigation_ai.storage import local_path
    path=local_path(case).resolve(strict=True);info=path.stat()
    if not path.is_file() or not isinstance(sources,(list,tuple)) or not sources or len(sources)>8 or any(type(s) is not str or not 1<=len(s.encode())<=160 for s in sources) or len(set(sources))!=len(sources):raise ValueError('INVALID_SCOPE')
    if provider not in ('openai','local'):raise ValueError('Conversational provider unsupported; no cloud fallback')
    if provider=='local':
        from .local import checked
        local=checked(local)
        if local['model']!=model:raise ValueError('Local model binding mismatch')
    elif local is not None:raise ValueError('Unexpected local binding')
    if not families or any(type(f) is not str for f in families) or not set(families)<=set(FAMILIES):raise ValueError('INVALID_FAMILIES')
    if type(model) is not str or not 1<=len(model.encode())<=256:raise ValueError('INVALID_MODEL')
    start,end=required_time(start),required_time(end)
    if start>=end:raise ValueError('INVALID_TIME_SCOPE')
    from .envelope import CLOUD_DEFAULT
    supplied={k:v for k,v in (limits or {}).items() if not (k=='request_bytes' and v is None)}
    resources={**DEFAULTS,**({'request_bytes':CLOUD_DEFAULT} if provider=='openai' else {}),**supplied}
    if provider=='local' and resources['request_bytes']>512*1024:raise ValueError('LOCAL_REQUEST_LIMIT')
    validate_limits(resources)
    result=dict(contract='conversational-authorization-v3' if local else 'conversational-authorization-v2',case=str(path),identity=[info.st_dev,info.st_ino],
        source_ids=list(sources),families=list(families),start=start,end=end,provider=provider,model=model,
        issued=time.time(),expires=None,limits=resources,
        temporal_policy='Record eligibility in [start,end); bounded full-record context including labeled out-of-window timestamps is authorized.',
        disclosure='Analyst context and bounded original evidence may be sent to the approved loopback endpoint; no cloud fallback.' if local else 'Analyst context and bounded original evidence may be sent to the configured OpenAI model.')
    if local:result['local']=local
    return result

def check(scope,case):
    path=Path(case).resolve(strict=True);info=path.stat()
    if scope.get('contract') not in ('conversational-authorization-v1','conversational-authorization-v2','conversational-authorization-v3') or str(path)!=scope['case'] or [info.st_dev,info.st_ino]!=scope['identity']:raise ValueError('CASE_IDENTITY_CHANGED')
    if scope.get('provider')=='local':
        from .local import checked
        if scope.get('contract')!='conversational-authorization-v3' or checked(scope.get('local'))['model']!=scope['model']:raise ValueError('LOCAL_AUTHORIZATION_INVALID')
    if scope.get('contract')=='conversational-authorization-v1' and (type(scope['expires']) not in (int,float) or scope['limits'].get('tool_seconds') is None or any(scope['limits'].get(k) is None for k in BUDGETS)):raise ValueError('INVALID_LEGACY_AUTHORIZATION')
    validate_limits(scope['limits'])
    if scope['expires'] is not None and time.time()>=scope['expires']:raise ValueError('AUTHORIZATION_EXPIRED')
