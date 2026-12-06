"""Offline model bounds and UI-independent resource presentation."""
import json
from .envelope import TRANSPORT_MAX
from functools import lru_cache
from importlib.metadata import distribution,PackageNotFoundError

@lru_cache(maxsize=32)
def model_capacity(model):
    # Only bundled metadata: no SDK import, network lookup, tokenizer download,
    # hidden readiness request or provider selection change.
    if model=='gpt-6.2-sol':
        return 922000,128000,'OpenAI documented 2026-12-03; context 1050000 tokens'
    try:
        path=distribution('litellm').locate_file('litellm/model_prices_and_context_window_backup.json')
        data=json.loads(path.read_text(encoding='utf-8'))
        value=data.get('openai/'+model,data.get(model,{}))
        incoming=value.get('max_input_tokens');outgoing=value.get('max_output_tokens')
        if type(incoming) is int and incoming>0 and type(outgoing) is int and outgoing>0:
            return incoming,outgoing,'bundled model metadata'
    except (OSError,ValueError,PackageNotFoundError):pass
    return 131072,8192,'conservative unknown-model fallback'

def request_capacity(model,limits,local=None):
    if local:
        from .local import checked
        incoming=checked(local)['context_tokens'];outgoing=incoming
        output=min(limits['output_tokens'],outgoing)
        from .local import wire_overhead
        return max(0,min(limits['request_bytes'],512*1024)-wire_overhead(local,output)),output,'independent HTTP byte ceiling; token measurement or explicit conservative fallback separately'
    else:incoming,outgoing,basis=model_capacity(model)
    output=min(limits['output_tokens'],outgoing)
    return limits['request_bytes'],output,basis


def capabilities(model):
    incoming,outgoing,basis=model_capacity(model)
    return dict(model=model,input_tokens=incoming,output_tokens=outgoing,
        context_tokens=1050000 if model=='gpt-6.2-sol' else incoming,
        provenance=basis,framing_tokens=2048,
        limitation='Bundled/unknown models conservatively share input and output capacity; not provider attestation.')


@lru_cache(maxsize=1)
def offline_encoding():
    """Existing checksum-validated tiktoken cache only. Never invoke its downloader."""
    import os,tempfile,hashlib,base64
    from pathlib import Path
    from types import FunctionType
    try:
        import tiktoken
        from tiktoken_ext import openai_public
        def cached(url,expected_hash=None):
            root=os.environ.get('TIKTOKEN_CACHE_DIR',os.environ.get('DATA_GYM_CACHE_DIR',str(Path(tempfile.gettempdir())/'data-gym-cache')))
            if not root:raise ValueError('cache disabled')
            path=Path(root)/hashlib.sha1(url.encode()).hexdigest()
            if path.stat().st_size>8*1024*1024:raise ValueError('cache too large')
            with path.open('rb') as stream:raw=stream.read(8*1024*1024+1)
            if len(raw)>8*1024*1024:raise ValueError('cache too large')
            if not expected_hash or hashlib.sha256(raw).hexdigest()!=expected_hash:raise ValueError('cache checksum')
            return {base64.b64decode(token):int(rank) for token,rank in (line.split() for line in raw.splitlines() if line)}
        constructor=openai_public.o200k_base
        # Clone trusted dependency function with a read-only loader; no global patch.
        safe=FunctionType(constructor.__code__,{**constructor.__globals__,'load_tiktoken_bpe':cached})
        return tiktoken.Encoding(**safe())
    except (ImportError,OSError,ValueError,TypeError,AttributeError):return None


def cloud_measure(model,limits,messages,tools):
    """Offline approximation, never a provider count or an extra disclosure."""
    from .provider import restore
    restored=[restore(m) for m in messages]
    # Include full native history/opaque Responses items and tool definitions.
    # Count transport-oriented JSON, not visible content alone. Actual SDK framing
    # can differ; opaque encrypted items are conservatively included as text.
    representation=json.dumps(dict(messages=restored,tools=tools),ensure_ascii=False,separators=(',',':'),allow_nan=False)
    size=len(json.dumps(dict(messages=messages,tools=tools),ensure_ascii=True,separators=(',',':'),allow_nan=False).encode())
    wire_size=len(json.dumps(dict(messages=restored,tools=tools),ensure_ascii=True).encode())
    cap=capabilities(model);output=min(limits['output_tokens'],cap['output_tokens'])
    tokenizer=offline_encoding() if model=='gpt-6.2-sol' else None
    measured=len(tokenizer.encode(representation,disallowed_special=())) if tokenizer else len(representation.encode())
    # Deliberate uncertainty margin beyond JSON tokenization, plus fixed framing.
    reserve=(measured+4)//5 if tokenizer else 0
    input_limit=min(cap['input_tokens'],cap['context_tokens']-output)-cap['framing_tokens']
    reason='request_bytes' if size>limits['request_bytes'] else 'transport_bytes' if wire_size>TRANSPORT_MAX else 'model_tokens' if measured+reserve>input_limit else 'fits'
    return dict(provider='openai',model=model,capacity=cap,output_tokens=output,
        input_tokens=measured,uncertainty_tokens=reserve,input_token_limit=input_limit,
        method='offline_o200k_approximation' if tokenizer else 'conservative_utf8_byte_token_fallback',
        request_bytes=size,request_byte_limit=limits['request_bytes'],transport_representation_bytes=wire_size,
        transport_byte_limit=TRANSPORT_MAX,actual_responses_wire_bytes=None,
        tool_catalog_bytes=len(json.dumps(tools,ensure_ascii=True).encode()),fits=reason=='fits',reason=reason,
        limitation='Approximate restored-history accounting, not exact Responses conversion/tokenization; no remote count request. Fallback is explicitly one UTF-8 byte per token plus framing.')


def usage_comparison(measurement,usage):
    reported=usage.get('prompt_tokens');estimate=measurement.get('input_tokens')
    return dict(method=measurement['method'],estimated_input_tokens=estimate,reported_input_tokens=reported,
        difference=reported-estimate if type(reported) is int and type(estimate) is int else None,
        limitation='One comparison does not establish tokenizer parity or universal accuracy.')


def attribution(reason,details=None):
    details=details or {}
    if reason=='TOOL_FAILURE':
        code=details.get('code');stage=details.get('stage')
        if code in ('AUTHORIZATION_FAILURE','EVIDENCE_INTEGRITY','WORKER_PROTOCOL','RESOURCE_PROTECTION'):
            return dict(category='security_or_integrity_refusal',recoverable=False)
        if stage=='argument_validation':return dict(category='model_behavior',recoverable=True,limitation='Invalid generated argument, not a judgment of reasoning quality.')
        return dict(category='unknown',recoverable=None,limitation='Tool failure alone does not establish a model defect; inspect stage and worker diagnostic.')
    if reason=='FORENSIC_COVERAGE':return dict(category='forensic_limitation',recoverable=None,limitation='Partial or missing retained evidence does not establish case-wide absence.')
    if reason in ('CONTEXT_CAPACITY','NOTEBOOK_CAPACITY','REPEATED_TOOL_FAILURE','NONPRODUCTIVE_REPETITION','NONADVANCING_CONTINUATION','INCONCLUSIVE_NO_PROGRESS','ACTIVE_TURN_CHECKPOINT'):
        return dict(category='application_restriction',recoverable=True,contributing_factor='model_behavior_or_policy' if reason in ('REPEATED_TOOL_FAILURE','NONPRODUCTIVE_REPETITION','INCONCLUSIVE_NO_PROGRESS') else 'application_policy')
    if reason in ('RESOURCE_LIMIT','DISCLOSURE_LIMIT','TOKEN_RESERVATION','RECORD_BUDGET','ANALYST_CANCELLED'):
        return dict(category='investigator_constraint',recoverable=True)
    if reason in ('READ_VIEW_UNAVAILABLE','PROVIDER_CHANGED','AUTHORIZATION_EXPIRED','CASE_IDENTITY_CHANGED','PAUSE_AUDIT_FAILED'):
        return dict(category='security_or_integrity_refusal',recoverable=False)
    if reason=='PROVIDER_FAILURE':
        category=details.get('category')
        return dict(category='provider_limitation' if category in ('rate_limited','quota_or_billing','provider_unavailable','provider_server_error','output_truncated','local_context_exhausted') else 'provider_or_response_failure',recoverable=True,limitation='Consult recorded provider category; not proof of model incapacity.')
    return dict(category='unknown',recoverable=None)
