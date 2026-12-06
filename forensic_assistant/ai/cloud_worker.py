"""One-shot isolated LiteLLM adapter. No evidence/request logging or tool execution."""
import json
import logging
import os
import sys

from .settings import PROVIDERS
from .provider_diagnostics import ProviderFailure, classify, error_metadata, request_features


def request_kwargs(request):
    provider = request['provider']
    if provider not in PROVIDERS or provider == 'local':
        raise ValueError('Invalid cloud provider')
    # Explicit provider + model, no router, fallback or provider-native tools.
    from .capabilities import CAPABILITIES, configure
    route = CAPABILITIES[provider].route
    from .openai_schema import investigation, briefing
    from .output_budget import ORDINARY_OUTPUT_TOKENS, FINAL_OUTPUT_TOKENS
    final_only = request.get('final_only') is True and request.get('handshake') is not True
    output_tokens = FINAL_OUTPUT_TOKENS if final_only else ORDINARY_OUTPUT_TOKENS
    if provider == 'openai' and request.get('handshake') is not True and briefing(request.get('schema')):
        from forensic_assistant.briefing import OPENAI_OUTPUT_TOKENS
        output_tokens = OPENAI_OUTPUT_TOKENS
    probe_tokens = 256 if provider in ('openai', 'gemini') and investigation(request.get('schema')) else 64
    if provider == 'gemini':
        from .readiness import SCHEMA
        probe_tokens = 512 if request.get('schema') == SCHEMA else 1024 if investigation(request.get('schema')) else 512
    kwargs = dict(model=route + '/' + request['model'],
                  custom_llm_provider=route, api_key=os.environ[PROVIDERS[provider][1]],
                  messages=request['messages'], stream=False, max_tokens=probe_tokens if request.get('handshake') is True else output_tokens,
                  timeout=request['timeout'], num_retries=0, drop_params=False)
    if provider == 'openai' and final_only:
        kwargs['max_completion_tokens'] = kwargs.pop('max_tokens')
    return configure(kwargs, provider, request.get('schema'))



def generate(request, sdk):
    if 'conversation' in request:
        from forensic_assistant.conversational_ai.provider import generate as conversational
        return conversational(request,sdk)
    kwargs = request_kwargs(request)
    if 'd2_body_sha256' in request:
        from .d2_transport import guarded_client
        if request.get('raw_diagnostics') or request.get('handshake'):
            raise ValueError('D2_UNSUPPORTED_MODE')
        from forensic_assistant.investigation_ai.d2_wire import schema_for
        if request['schema'] != schema_for(request['messages']) or request['provider'] != 'openai':
            raise ValueError('D2_SCHEMA_MISMATCH')
        kwargs.pop('max_tokens', None)
        kwargs['max_completion_tokens'] = 1024
        # Never initialize a provider readiness probe or fallback for D2.
        with guarded_client({**request, '_key':kwargs['api_key']}) as client:
            try:result=complete({**kwargs, 'client':client}, sdk, d2=True)
            except Exception:
                if client._locard_d2_failure is not None:raise ProviderFailure(**client._locard_d2_failure) from None
                raise
            if client._locard_d2_failure is not None:raise ProviderFailure(**client._locard_d2_failure) from None
            return result
    raw = None
    if request.get('raw_diagnostics') is True:
        from .raw_diagnostics import entry
        original = sdk
        class Capture:
            def completion(self, **kw):
                nonlocal raw
                try:
                    result = original.completion(**kw)
                except Exception as error:
                    raw = entry('raw_provider_error', getattr(error, 'message', ''))
                    raise
                try: raw = entry('raw_model_output', result.choices[0].message.content)
                except (AttributeError, IndexError, TypeError): pass
                return result
        sdk = Capture()
    try:
        result = complete(kwargs, sdk)
        if raw: result['raw_diagnostic'] = raw
        return result
    except Exception as exc:
        from .schema_diagnostics import profiles
        anthropic_detail = {}
        if request['provider'] == 'anthropic':
            from .anthropic_diagnostics import extract
            anthropic_detail = extract(exc)
        metadata = {**error_metadata(exc), **anthropic_detail, **profiles(request['provider'], request.get('schema')), 'request_features': request_features(kwargs)}
        failure = ProviderFailure(classify(exc), exc.stage if isinstance(exc, ProviderFailure) else
                              'timeout' if classify(exc) == 'timeout' else 'provider_request',
                              metadata=metadata)
        if raw: failure.raw_diagnostic = raw
        raise failure from None


def complete(kwargs, sdk, *, d2=False):
    result = sdk.completion(**kwargs)
    gemini_detail = None
    gemini_metadata = {}
    if kwargs.get('custom_llm_provider') == 'gemini':
        from .gemini_usage import extract as usage_counts
        gemini_metadata = {'gemini_usage': usage_counts(result), 'max_output_tokens': kwargs['max_tokens']}
        from .gemini_adapter import extract
        try:
            _, gemini_detail = extract(result)
        except ProviderFailure as exc:
            detail = exc.metadata.get('gemini_response', {})
            from .response_envelope import content
            envelope_detail = {}
            envelope_failure = None
            try:
                content(result, kwargs)
            except ProviderFailure as detected:
                envelope_detail = detected.metadata
                envelope_failure = detected
            if detail.get('finish_reason') == 'length':
                raise ProviderFailure('output_truncated', 'provider_generation', metadata={
                    'gemini_response': detail, **gemini_metadata, **envelope_detail}) from None
            if envelope_failure is not None:
                raise ProviderFailure(envelope_failure.category, envelope_failure.stage,
                    metadata={**exc.metadata, **gemini_metadata, **envelope_detail}) from None
            raise ProviderFailure(exc.category, exc.stage, metadata={**exc.metadata, **gemini_metadata}) from None
    try:
        from .response_envelope import content
        observation = {}
        text = content(result, kwargs, observation=observation, explicit_refusal=d2)
        usage = getattr(result, 'usage', None)
        return {'text': text, **({'finish_reason': observation['finish_reason']} if kwargs.get('custom_llm_provider') == 'openai' else {}), **({'gemini_response':gemini_detail, **gemini_metadata} if gemini_detail else {}), 'usage': {name: getattr(usage, name) for name in
                ('prompt_tokens', 'completion_tokens', 'total_tokens')
                if type(getattr(usage, name, None)) is int and 0 <= getattr(usage, name) <= 10000000}}
    except (AttributeError, IndexError, TypeError, UnicodeError):
        raise ProviderFailure('structured_validation', 'structured_validation') from None



def main():
    # Parent owns bounded wall-clock termination. No provider exception is serialized.
    output = sys.stdout
    request = {}; worker_stage='sdk_import'
    try:
        from forensic_assistant.conversational_ai.envelope import TRANSPORT_MAX
        raw=sys.stdin.buffer.read(TRANSPORT_MAX+1)
        if len(raw)>TRANSPORT_MAX:raise ValueError('Cloud input limit')
        request=json.loads(raw)
        if 'conversation' not in request and len(raw)>1024*1024:raise ValueError('Legacy cloud input limit')
        del raw
        with open(os.devnull, 'w') as sink:
            sys.stdout = sys.stderr = sink
            logging.disable(logging.CRITICAL)
            os.environ['LITELLM_LOCAL_MODEL_COST_MAP'] = 'True'
            os.environ['LITELLM_TELEMETRY'] = 'False'
            os.environ['DO_NOT_TRACK'] = '1'
            os.environ['LITELLM_MODE'] = 'PRODUCTION'
            os.environ['PYTHON_DOTENV_DISABLED'] = '1'
            import litellm
            litellm.telemetry = False
            litellm.set_verbose = False
            litellm.callbacks = []
            litellm.success_callback = []
            litellm.failure_callback = []
            worker_stage='dispatch'
            result = generate(request, litellm)
        output.write(json.dumps(result))
    except BaseException as exc:
        # Never include str(exc), response bodies, headers or request metadata.
        category = classify(exc)
        metadata=error_metadata(exc)
        if type(request) is dict and 'conversation' in request and 'conversation' not in metadata:
            from forensic_assistant.conversational_ai.diagnostics import detail
            metadata['conversation']=detail(worker_stage,exc)
            if category=='unknown_provider_error':category='conversation_adapter'
        output.write(json.dumps({**({'raw_diagnostic': exc.raw_diagnostic} if hasattr(exc, 'raw_diagnostic') else {}), 'error': category, 'metadata': metadata,
                                 'stage': exc.stage if isinstance(exc, ProviderFailure) else 'timeout' if category == 'timeout' else 'provider_request'}))
    finally:
        output.flush()


if __name__ == '__main__':
    main()
    # This is a one-shot IPC worker. SDK background executors must not keep a
    # completed response alive until the parent's request deadline. main flushes
    # the sole response first; the parent still closes its owned process job.
    os._exit(0)
