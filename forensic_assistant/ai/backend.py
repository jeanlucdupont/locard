"""Inference selection only: callers retain retrieval, approval and validation."""
from contextvars import ContextVar
from contextlib import contextmanager
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from . import settings, runtime
from forensic_assistant.llm.client import LocalClient, LLMError
from forensic_assistant.investigation_ai.lifecycle import WorkerJob


PREPARATION_FAMILY = ContextVar('preparation_family', default='investigation')
OPERATION = ContextVar('model_operation', default='request')


@contextmanager
def model_operation(name):
    token = OPERATION.set(name if name in ('investigation', 'advisory') else 'request')
    try:
        yield
    finally:
        OPERATION.reset(token)


STATUS = ContextVar('ai_status', default=None)
RESTART = ContextVar('ai_restart_confirmation', default=None)


@contextmanager
def restart_confirmation(read, indicator=None):
    def confirm():
        if indicator:
            indicator.stop()
        print('Local AI configuration changed.')
        return read('Restart the managed AI runtime now? [Y/n]: ').strip().lower() in ('', 'y', 'yes')
    token = RESTART.set(confirm if callable(read) else None)
    try:
        yield
    finally:
        RESTART.reset(token)

@contextmanager
def status_callback(callback):
    token = STATUS.set(callback)
    try:
        yield
    finally:
        STATUS.reset(token)


def waiting_label():
    name = settings.PROVIDERS[settings.load()['provider']][0]
    return 'Waiting for ' + ('local AI' if name == 'Local' else name) + '...'


def redact(text):
    for _, variable in settings.PROVIDERS.values():
        secret = os.environ.get(variable, '') if variable else ''
        if secret:
            text = text.replace(secret, '[REDACTED]')
    return text


class ModelBackend:
    def __init__(self, endpoint=None, timeout=120, *, config=None):
        if not 0 < timeout <= 600:
            raise ValueError('Timeout must be 1..600 seconds')
        self.config = settings.validate(config) if config is not None else settings.load()
        self.endpoint = endpoint
        if endpoint:
            from forensic_assistant.llm.client import endpoint_parts
            endpoint_parts(endpoint)
        self.timeout = timeout
        self.provider_name = 'local' if endpoint else self.config['provider']
        self.model_name = Path(self.config['model_path']).name if self.provider_name == 'local' else self.config['model']
        self.last_metadata = {}
        self.managed = None
        self._worker = False
        self._compatibility = None
        self._request_started = False
        # Process-local baseline option; never a credential or persisted preference.
        self.conversation_reasoning_effort = None
        if self.provider_name == 'openai':
            effort = os.environ.get('LOCARD_OPENAI_REASONING_EFFORT', '').strip()
            if effort and effort not in ('low', 'medium', 'high', 'xhigh', 'max'):
                raise ValueError('Invalid LOCARD_OPENAI_REASONING_EFFORT')
            self.conversation_reasoning_effort = effort or None

    def identify(self):
        return dict(provider=self.provider_name, model=redact(self.model_name),
                    mode='local' if self.provider_name == 'local' else 'cloud',
                    identity_basis='Configured model; weights/provider execution not attested')

    def health(self):
        if self.provider_name == 'local':
            return runtime.status() if not self.endpoint else {'runtime': 'external endpoint', 'owned': False}
        return {'key_available': bool(os.environ.get(settings.PROVIDERS[self.provider_name][1]))}

    def supports_structured_output(self):
        # Model support is checked by the provider on each call; never drop schema.
        return 'canonical local validation required on every response; synthetic diagnostics are explicit'

    def prepare(self, phase=None):
        from forensic_assistant.session_recording import require
        require()
        if self.provider_name == 'local' and not self.endpoint:
            startup = {**self.config, 'startup_seconds': min(self.config['startup_seconds'], max(1, int(self.timeout)))}
            self.endpoint, self.managed = runtime.acquire(startup, phase, RESTART.get())
        elif self.provider_name != 'local':
            try:
                settings.key(self.provider_name)
            except ValueError:
                from .provider_diagnostics import record
                record(self.provider_name, self.model_name, 'configuration', 'missing_key')
                raise
            from . import readiness
            from .provider_diagnostics import ProviderFailure
            if self._worker:
                if not readiness.accept(self.config, self._compatibility):
                    raise ProviderFailure('compatibility_failed', 'configuration')
                return self
            result = readiness.status(self.config)
            if self._request_started and self._compatibility is None:
                raise ProviderFailure('compatibility_failed', 'configuration')
            # Explicit failed diagnostics remain visible and fail closed. An
            # unchecked model is tested by the actual request's strict contract,
            # never by an extra automatic synthetic completion.
            if result.get('readiness_category') == 'cancelled':
                raise KeyboardInterrupt()
            if result.get('provider_readiness') != 'unchecked':
                ready = result.get(PREPARATION_FAMILY.get()+'_compatibility', result['locard_compatibility'])
                if ready != 'ready':
                    raise ProviderFailure('compatibility_failed' if result['locard_compatibility'] == 'failed' else result['readiness_category'], result['readiness_stage'])
            self._compatibility = readiness.export(self.config)
        return self

    def descriptor(self):
        from . import readiness, raw_diagnostics
        decision = (self._compatibility if self._request_started else readiness.export(self.config)) if self.provider_name != 'local' else None
        return dict(config=self.config, endpoint=self.endpoint, managed=self.managed,
                    provider=self.provider_name, compatibility=decision, raw_diagnostics=raw_diagnostics.enabled)

    @classmethod
    def restore(cls, value):
        result = cls(endpoint=value['endpoint'], timeout=120, config=value['config'])
        result.provider_name = value['provider']
        result.endpoint = value['endpoint']
        result.managed = value['managed']
        result._worker = True
        result._compatibility = value.get('compatibility')
        from . import raw_diagnostics
        raw_diagnostics.enabled = value.get('raw_diagnostics') is True
        return result

    def complete(self, messages, schema=None):
        from forensic_assistant.session_recording import require, record
        require()
        record('provider_preparation', dict(provider=self.provider_name, model=self.model_name), required=True)
        # Existing callers enforce narrower question/evidence bounds. This ceiling
        # also bounds IPC and rejects accidentally passing database-sized payloads.
        payload = json.dumps({'messages': messages, 'schema': schema}, ensure_ascii=True).encode()
        if len(payload) > 512 * 1024:
            raise LLMError('Model request exceeds the disclosure size limit')
        started = time.monotonic()
        from .openai_schema import investigation, decomposition, synthesis
        family_token = PREPARATION_FAMILY.set('investigation' if investigation(schema) or decomposition(schema) or synthesis(schema) else 'advisory')
        try:
            self.prepare(STATUS.get())
        finally:
            PREPARATION_FAMILY.reset(family_token)
        if self.provider_name != 'local':
            started = time.monotonic()  # Certification is outside the real request clock.
            self._request_started = True
        remaining = self.timeout - (time.monotonic() - started)
        if remaining <= 0:
            raise LLMError('Model request timed out during startup')
        if STATUS.get():
            STATUS.get()("Waiting for " + ("local AI" if self.provider_name == "local" else settings.PROVIDERS[self.provider_name][0]) + "...")
        lease = None
        success = False
        try:
            if self.managed:
                lease = runtime.request(self.managed, 'begin', seconds=remaining)['lease']
            if self.provider_name == 'local':
                client = LocalClient(self.endpoint, remaining)
                text = client.complete(messages, schema)
                usage = client.last_metadata.get('usage', {})
            else:
                result = self._cloud(messages, schema, timeout=remaining)
                text, usage = result['text'], result['usage']
            self.last_metadata = {**self.identify(), 'usage': usage,
                                  **({'finish_reason':result['finish_reason']} if self.provider_name == 'openai' and 'finish_reason' in result else {}),
                                  **({'anthropic_strategy':result['anthropic_strategy']} if self.provider_name == 'anthropic' and 'anthropic_strategy' in result else {}),
                                  'elapsed_seconds': round(time.monotonic() - started, 6)}
            success = True
            return redact(text)
        finally:
            if lease:
                try:
                    runtime.request(self.managed, 'end', lease=lease, success=success)
                except (OSError, ValueError):
                    # Lease expiry bounds orphaned clients, without stopping others.
                    pass

    def _cloud(self, messages, schema, *, timeout=None, handshake=False):
        from .provider_diagnostics import ProviderFailure, record
        started = time.monotonic()
        from .schema_diagnostics import profiles
        shape = profiles(self.provider_name, schema)
        try:
            from .response_contract import validator
            validator(schema)  # Validate the contract before any evidence leaves the process.
            from .capabilities import INVESTIGATION_STRATEGIES
            from .openai_schema import investigation
            if INVESTIGATION_STRATEGIES.get(self.provider_name) == 'two_stage_tool_schema' and investigation(schema):
                from .anthropic_strategy import generate
                result = generate(self,messages,schema,self.timeout if timeout is None else timeout,handshake)
            else:
                result = self._cloud_request(messages, schema, timeout=timeout, handshake=handshake)
            if self.provider_name == 'gemini':
                from .gemini_adapter import validate_response
                validate_response(result['text'],schema,result.get('gemini_response', {}))
            from .openai_schema import response
            result = {**result, 'text': response(self.provider_name, result['text'], schema)}
            gemini_metadata = {}
            if self.provider_name == 'gemini':
                from .provider_diagnostics import safe_metadata
                gemini_metadata = safe_metadata(result)
                gemini_metadata['gemini_response'] = {**gemini_metadata.get('gemini_response', {}), 'json_parse':'success', 'wire_validation':'passed'}
                gemini_metadata['gemini_canonical_validation'] = 'passed'
            if not handshake or self.provider_name == 'gemini' or 'anthropic_strategy' in result:
                from .capabilities import CAPABILITIES
                record(self.provider_name, self.model_name, 'structured_validation', 'response_validated',
                       time.monotonic()-started, operation='handshake' if handshake else OPERATION.get(), usage=result.get('usage'),
                       metadata={**shape, **gemini_metadata, **({'anthropic_strategy':result['anthropic_strategy'],'provider_schema_profile':result['provider_schema_profile']} if 'anthropic_strategy' in result else {}), 'request_features': {'structured_output': CAPABILITIES[self.provider_name].mode}})
            return result
        except ProviderFailure as exc:
            if not handshake:
                from . import readiness
                if exc.category != 'timeout':
                    readiness.invalidate(self.config)
                    self._compatibility = None
                from .capabilities import CAPABILITIES
                metadata = {**shape, 'request_features': {'structured_output': CAPABILITIES[self.provider_name].mode}, **exc.metadata}
                record(self.provider_name, self.model_name, exc.stage, exc.category, time.monotonic()-started, operation=OPERATION.get(), metadata=metadata)
            raise
        except (OSError, ValueError):
            if not handshake:
                from . import readiness
                readiness.invalidate(self.config)
                self._compatibility = None
                record(self.provider_name, self.model_name, 'provider_request', 'provider_failure', time.monotonic()-started)
            raise ProviderFailure('provider_failure') from None

    @classmethod
    def local_conversation(cls,endpoint,model,context=32768,temperature=0.2,parallel=False):
        from forensic_assistant.conversational_ai.local import configuration
        value=configuration(endpoint,model,context,temperature,parallel)
        result=cls(endpoint=value['endpoint'],config=settings.defaults())
        result.model_name=model;result._conversation_local=value
        return result

    def conversation_binding(self):
        from forensic_assistant.conversational_ai.local import checked
        value=checked(self._conversation_local)
        if self.endpoint!=value['endpoint'] or self.model_name!=value['model'] or self.provider_name!='local':raise ValueError('LOCAL_PROVIDER_CHANGED')
        return dict(value)

    def converse(self, messages, tools, *, timeout=None, output_tokens=8192, tool_choice='auto'):
        """Native tools with the same sanitized diagnostic boundary as completions."""
        from forensic_assistant.conversational_ai.provider import validate
        from forensic_assistant.conversational_ai.diagnostics import shape,detail
        from .provider_diagnostics import ProviderFailure,record,error_metadata,classify
        started=time.monotonic();location='configuration'
        timeout=self.timeout if timeout is None else timeout
        metadata={'conversation':shape(tools,output_tokens,timeout)}
        try:
            if self.provider_name=='local':
                from forensic_assistant.conversational_ai.local import dispatch
                metadata['conversation']['transport']='loopback_openai_native'
                binding=self.conversation_binding()
                location='dispatch'
                result=dispatch(binding,messages,tools,timeout,output_tokens,tool_choice,measurement=getattr(self,'_context_meter',None))
                validate(result)
                record('local',self.model_name,'response_parse','response_validated',time.monotonic()-started,
                       operation='conversation',metadata=metadata,usage=result['usage'])
                self.last_metadata={'usage':result['usage'],'cost':None,'elapsed_seconds':time.monotonic()-started}
                return result
            if self.provider_name != 'openai' or self.endpoint:
                raise ValueError('Conversational provider unsupported; no cloud fallback')
            if tool_choice not in ('auto','required','none'):raise ValueError('Invalid tool choice')
            from forensic_assistant.conversational_ai.envelope import TRANSPORT_MAX
            if len(json.dumps({'messages':messages,'tools':tools},ensure_ascii=True).encode())>TRANSPORT_MAX:
                raise ValueError('Conversational request byte limit')
            # Native tool compatibility is independent of the legacy structured
            # response readiness cache. Authentication is still checked locally.
            try: settings.key(self.provider_name)
            except ValueError: raise ProviderFailure('missing_credential','configuration') from None
            location='dispatch'
            result=self._cloud_request(messages,None,timeout=timeout,
                conversation=dict(tools=tools,output_tokens=output_tokens,tool_choice=tool_choice,
                                  reasoning_effort=self.conversation_reasoning_effort))
            location='validation';validate(result)
            metadata['conversation'].update(detail(location,finish=result['finish_reason']))
            metadata['conversation'].update(result['usage'])
            record(self.provider_name,self.model_name,'response_parse','response_validated',time.monotonic()-started,
                   operation='conversation',metadata=metadata,usage=result['usage'])
            self.last_metadata={'usage':result['usage'],'cost':None}
            return result
        except Exception as exc:
            # Audit failures retain their own fail-closed control flow.
            from forensic_assistant.activity import AuditError
            if isinstance(exc,AuditError):raise
            category=exc.category if isinstance(exc,ProviderFailure) else 'conversation_adapter'
            stage=exc.stage if isinstance(exc,ProviderFailure) else 'configuration' if location=='configuration' else 'response_parse'
            extra=error_metadata(exc)
            metadata.update({k:v for k,v in extra.items() if k!='conversation'})
            metadata['conversation'].update(extra.get('conversation') or detail(location,exc))
            logged=record(self.provider_name,self.model_name,stage,category,time.monotonic()-started,operation='conversation',metadata=metadata)
            failure=ProviderFailure(category,stage,metadata=metadata)
            if not logged:
                from .provider_diagnostics import REASONS
                failure.args=(REASONS[failure.category]+'. Provider diagnostic log could not be persisted.',)
            raise failure from None

    def complete_d2(self, messages, body_sha256):
        """Called only inside D2's fresh-grant supervisor; no readiness requests."""
        from forensic_assistant.investigation_ai.d2_wire import schema_for
        if self.provider_name != 'openai' or self.endpoint or self.managed:
            raise ValueError('D2_PROVIDER_SCOPE')
        return self._cloud_request(messages, schema_for(messages), timeout=self.timeout, d2_body_sha256=body_sha256)

    def _cloud_request(self, messages, schema, *, timeout=None, handshake=False, d2_body_sha256=None, conversation=None):
        from forensic_assistant.session_recording import require, record
        require()
        record('provider_dispatch_boundary', dict(provider=self.provider_name, model=self.model_name,
               handshake=bool(handshake), exposure='attempt may follow; not transport confirmation'), required=True)
        from .provider_diagnostics import ProviderFailure, STAGES
        timeout = self.timeout if timeout is None else timeout
        from importlib.util import find_spec
        if find_spec('litellm') is None:
            raise ProviderFailure('missing_dependency', 'configuration')
        variable = settings.PROVIDERS[self.provider_name][1]
        env = runtime.clean_environment()
        env[variable] = settings.key(self.provider_name)
        env.update(LITELLM_LOCAL_MODEL_COST_MAP='True', LITELLM_TELEMETRY='False', DO_NOT_TRACK='1')
        from . import raw_diagnostics
        from .output_budget import FINAL_ONLY
        request = dict(final_only=FINAL_ONLY.get(), provider=self.provider_name, model=self.model_name, messages=messages,
                       schema=schema, timeout=timeout, handshake=handshake, raw_diagnostics=raw_diagnostics.enabled)
        if conversation is not None:
            request.update(conversation=conversation,raw_diagnostics=False,final_only=False)
        if d2_body_sha256 is not None:
            request.update(d2_body_sha256=d2_body_sha256, raw_diagnostics=False, final_only=False)
        from forensic_assistant.conversational_ai.envelope import TRANSPORT_MAX
        payload=json.dumps(request).encode()
        if len(payload)>(TRANSPORT_MAX if conversation is not None else 1024*1024):raise ValueError('Cloud worker request byte limit')
        process = subprocess.Popen([sys.executable, '-B', '-m', 'forensic_assistant.ai.cloud_worker'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env,
            cwd=str(Path(__file__).resolve().parents[2]),
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
        job = None
        try:
            job = WorkerJob(process.pid) if os.name == 'nt' else None
            output, _ = process.communicate(payload, timeout=timeout)
            if process.returncode:
                raise ProviderFailure('provider_failure')
            if len(output) > 2 * 1024 * 1024:
                raise ValueError()
            result = json.loads(output)
            if type(result) is dict and 'raw_diagnostic' in result:
                raw_entry=result.pop('raw_diagnostic')
                if self.provider_name == 'anthropic' and type(raw_entry) is dict:
                    from .anthropic_strategy import RAW_STAGE
                    if RAW_STAGE.get() in ('stage1','stage2'):raw_entry={**raw_entry,'stage':RAW_STAGE.get()}
                raw_diagnostics.capture(raw_entry)
            if type(result) is dict and set(result) in ({'error', 'stage'}, {'error', 'stage', 'metadata'}):
                raise ProviderFailure(result['error'],
                                      result['stage'] if type(result['stage']) is str and result['stage'] in STAGES else 'provider_request',
                                      metadata=result.get('metadata'))
            if conversation is not None:
                from forensic_assistant.conversational_ai.provider import validate
                return validate(result)
            allowed = ({'text', 'usage'}, {'text', 'usage', 'gemini_response', 'gemini_usage', 'max_output_tokens'}) if self.provider_name == 'gemini' else ({'text', 'usage'},)
            if self.provider_name == 'openai':
                allowed += ({'text', 'usage', 'finish_reason'},)
                if 'finish_reason' in result and result['finish_reason'] not in ('stop', 'end_turn'):
                    raise ValueError()
            if set(result) not in allowed:
                raise ValueError()
            return result
        except subprocess.TimeoutExpired:
            raise ProviderFailure('timeout', 'timeout') from None
        except (ValueError, KeyError, TypeError) as exc:
            if conversation is not None:
                from forensic_assistant.conversational_ai.diagnostics import detail
                raise ProviderFailure('conversation_envelope','response_parse',metadata={'conversation':detail('validation',exc)}) from None
            raise ProviderFailure('response_parse', 'response_parse') from None
        finally:
            if job: job.close()
            if process.poll() is None: process.kill()
            process.wait(timeout=5)


def backend(endpoint=None, timeout=120):
    return ModelBackend(endpoint, timeout)
