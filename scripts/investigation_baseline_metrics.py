"""Read-only verified conversation metrics; no case access or provider requests."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from forensic_assistant.conversational_ai.workspace import events

SEARCHES={'search_evidence','timeline','around','discover_security_signals','discover_execution_behaviors','activity_overview'}

def summarize(path,rates=None):
    return summarize_events(events(path),rates)

def summarize_events(stream,rates=None):
    totals={k:0 for k in ('prompt_tokens','cached_input_tokens','completion_tokens','reasoning_tokens')}
    missing={k:0 for k in totals};attempts=responses=searches=failed=incomplete=inspections=0
    search_seconds=0.;missing_search_timing=0;terminal={};configuration={};conclusions=[];scope={};last_answer=None
    execution=None;last_pause=None;last_failure=None;final_response=False;assessment=False;last_turn=None
    capacities=[];reconciliations=[];origins={};reasoning_states={'adapter_reported_zero':0,'adapter_reported_positive':0,'missing':0}
    consolidations=reductions=0;failures=[];analyst_exit=None
    for event in stream:
        kind=event['kind'];data=event['data']
        if kind=='analyst_session_end':analyst_exit=data.get('command')
        if kind=='analyst_message':execution='started';last_turn=event.get('sequence');final_response=False;assessment=False
        if kind=='paused':execution='paused';last_pause=data
        if kind=='failure':execution='failed';last_failure=data
        if kind in ('tool_failure','failure','paused'):failures.append(dict(kind=kind,sequence=event.get('sequence'),**data))
        if kind=='turn_complete':execution='answer_returned_not_forensic_completion'
        if kind=='completion_assessment':assessment=True
        if kind=='context_consolidation':consolidations+=1
        if kind=='context_result_reduction':reductions+=1
        if kind in ('context_candidate','context_capacity'):capacities.append(dict(sequence=event.get('sequence'),kind=kind,**data))
        if kind=='cloud_context_usage':reconciliations.append(data)
        if kind=='tool_attempt':
            origin=data.get('origin','model_selected');origins[origin]=origins.get(origin,0)+1
        if kind=='provider_response':
            if data.get('finish_reason')=='stop':final_response=True
            reasoning=data.get('usage',{}).get('reasoning_tokens')
            reasoning_states['missing' if type(reasoning) is not int else 'adapter_reported_zero' if reasoning==0 else 'adapter_reported_positive']+=1
        if kind=='authorization':scope={k:data[k] for k in ('provider','model','source_ids','start','end')}
        if kind=='provider_configuration':configuration=data
        if kind=='provider_attempt':attempts+=1
        if kind=='provider_response':
            responses+=1;configuration=data.get('provider_settings',configuration)
            if data.get('finish_reason')=='stop':last_answer=data.get('text')
            for key in totals:
                amount=data.get('usage',{}).get(key)
                if type(amount) is int:totals[key]+=amount
                else:missing[key]+=1
        if kind=='tool_attempt':
            if data.get('name') in SEARCHES:searches+=1
            if data.get('name') in ('show_evidence','preliminary_original'):inspections+=1
        if kind in ('tool_result','tool_failure') and data.get('name',data.get('tool')) in SEARCHES:
            duration=data.get('duration_seconds')
            if isinstance(duration,(int,float)):search_seconds+=duration
            else:missing_search_timing+=1
            if kind=='tool_failure':failed+=1
            else:
                result=data.get('result',{});coverage=result.get('coverage',{})
                if result.get('next_offset') is not None or result.get('truncated') or any(coverage.get(k) is False for k in ('complete','analysis_complete','counts_complete','presentation_complete')):incomplete+=1
        if kind=='completion_assessment':conclusions.append(data)
        if kind=='terminal':terminal=data
    estimate=None
    if rates and responses and not any(missing[k] for k in ('prompt_tokens','cached_input_tokens','completion_tokens')) and totals['cached_input_tokens']<=totals['prompt_tokens']:
        estimate=((totals['prompt_tokens']-totals['cached_input_tokens'])*rates[0]+totals['cached_input_tokens']*rates[1]+totals['completion_tokens']*rates[2])/1_000_000
    return dict(investigation_outcome=dict(last_execution=execution,last_turn_sequence=last_turn,
        most_recent_pause=last_pause,most_recent_failure=last_failure,final_model_response_in_last_turn=final_response if last_turn is not None else None,
        assessment_in_last_turn=assessment if last_turn is not None else None,
        investigator_ended_session=True if analyst_exit in ('/exit','/cancel') else None,analyst_exit_command=analyst_exit,normal_session_close=terminal.get('termination')=='COMPLETED' if terminal else None,
        terminal_session_status=terminal.get('termination'),forensic_completion='not established by operational telemetry',
        known_incomplete=execution in ('paused','failed','started') if execution is not None else None),
        failure_diagnostics=failures,capacity_decisions=capacities,estimated_vs_reported=reconciliations,operation_origins=origins,
        reasoning_usage_states=reasoning_states,context_consolidations=consolidations,result_reductions=reductions,
        evidence_accounting={k:terminal.get('usage',{}).get(k) for k in ('records_retrieved','records_disclosed','evidence_bytes','workspace_items_projected')},scope=scope,provider_configuration=configuration,model_attempts=attempts,provider_responses=responses,
        usage_reported=totals,usage_missing_response_counts=missing,attempts_without_response=attempts-responses,
        timing=terminal.get('timing'),active_seconds=terminal.get('usage',{}).get('active_seconds'),
        evidence_search_seconds_reported=search_seconds,searches_missing_duration=missing_search_timing,
        evidence_search_attempts=searches,failed_searches=failed,incomplete_search_pages=incomplete,original_inspection_attempts=inspections,
        estimated_reported_token_cost_usd=estimate,assumed_rates_per_million=rates,
        cost_limitation='Estimate for reported tokens only; excludes cache-write surcharges, other charges and unreported attempts. Reasoning tokens are a subset of output, not added again. Tier/context pricing must match the supplied rates; not an invoice or financial limit.',
        recorded_conclusions=conclusions,last_model_answer_unverified=last_answer,termination=terminal.get('termination'),cleanup_confirmed=terminal.get('cleanup_confirmed'),
        read_view_confirmed=terminal.get('read_view_confirmed'),integrity='Journal and manifest chain verified; not proof of semantic correctness.')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('transcript',type=Path)
    parser.add_argument('--rates',type=float,nargs=3,metavar=('INPUT','CACHED_INPUT','OUTPUT'),help='USD per million tokens; no network pricing lookup')
    args=parser.parse_args()
    if args.rates and any(v<0 or not __import__('math').isfinite(v) for v in args.rates):parser.error('Rates must be finite and nonnegative')
    print(json.dumps(summarize(args.transcript,args.rates),indent=2))
