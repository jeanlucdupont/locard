"""OpenAI baseline transport/metrics only; never send evidence to a provider."""
import json,socket
from types import SimpleNamespace as N
import pytest
from test_conversational_provider import request,response
from forensic_assistant.conversational_ai import provider
from forensic_assistant.ai import settings,backend

def test_explicit_reasoning_and_usage(monkeypatch):
    monkeypatch.setattr(settings,'key',lambda _: 'synthetic-secret')
    req=request();req['model']='gpt-6.2-sol';req['conversation']['reasoning_effort']='high'
    class SDK:
        def completion(self,**kwargs):
            assert kwargs['model']=='openai/responses/gpt-6.2-sol'
            assert kwargs['store'] is False and kwargs['reasoning_effort']=='high'
            assert kwargs['num_retries']==0 and kwargs['drop_params'] is False
            result=response();result.usage=N(prompt_tokens=100,completion_tokens=20,total_tokens=120,
                prompt_tokens_details=N(cached_tokens=40),completion_tokens_details=N(reasoning_tokens=12))
            return result
    result=provider.generate(req,SDK())
    assert result['usage']['cached_input_tokens']==40
    assert result['usage'].get('reasoning_tokens')==12
    assert result['provider_settings']==dict(model='gpt-6.2-sol',reasoning_effort='high',transport='litellm_responses',store=False)
    assert 'synthetic-secret' not in json.dumps(result)

def test_process_local_effort_and_propagation(monkeypatch):
    config=settings.defaults();config.update(provider='openai',model='gpt-6.2-sol',cloud_acknowledged=True)
    monkeypatch.setenv('LOCARD_OPENAI_REASONING_EFFORT','high');monkeypatch.setattr(settings,'key',lambda _: 'synthetic')
    client=backend.ModelBackend(config=config)
    def cloud(messages,schema,**kwargs):
        assert kwargs['conversation']['reasoning_effort']=='high'
        return dict(text='Synthetic',tool_calls=[],finish_reason='stop',usage={},cost=None)
    monkeypatch.setattr(client,'_cloud_request',cloud)
    monkeypatch.setattr('forensic_assistant.ai.provider_diagnostics.record',lambda *a,**k:True)
    client.converse([],[],timeout=3)
    assert 'reasoning' not in settings.defaults() and config['model']=='gpt-6.2-sol'
    monkeypatch.setenv('LOCARD_OPENAI_REASONING_EFFORT','invented')
    with pytest.raises(ValueError,match='LOCARD_OPENAI'):backend.ModelBackend(config=config)
    assert backend.ModelBackend(config=settings.defaults()).provider_name=='local'

@pytest.mark.parametrize('reasoning',[None,0,12])
def test_real_litellm_responses_wire_without_network(monkeypatch,reasoning):
    monkeypatch.setenv('LITELLM_LOCAL_MODEL_COST_MAP','True');monkeypatch.setenv('LITELLM_TELEMETRY','False')
    monkeypatch.setenv('PYTHON_DOTENV_DISABLED','1');monkeypatch.setattr(settings,'key',lambda _: 'synthetic')
    def forbidden(*a,**k):
        raise AssertionError('Unexpected network attempt')
    monkeypatch.setattr(socket.socket,'connect',forbidden)
    import httpx,openai,litellm,tiktoken
    # Only adapter-side fallback estimation is stubbed; API usage is supplied below.
    fake_encoding=N(name='cl100k_base',encode=lambda *a,**k:[1],decode=lambda *a,**k:'synthetic')
    monkeypatch.setattr(tiktoken,'get_encoding',lambda *a,**k:fake_encoding)
    monkeypatch.setattr(tiktoken,'encoding_for_model',lambda *a,**k:fake_encoding)
    monkeypatch.setattr(socket,'getaddrinfo',forbidden)
    monkeypatch.setattr(litellm,'token_counter',lambda *a,**k:1)
    seen=[]
    def respond(req):
        assert req.url.path=='/v1/responses';body=json.loads(req.content);seen.append(body)
        assert body['model']=='gpt-6.2-sol' and body['store'] is False
        assert body['reasoning']['effort']=='high'
        assert 'reasoning.encrypted_content' in body['include']
        assert body['max_output_tokens']==512 and body['tools']
        if len(seen)==1:
            output=[dict(type='reasoning',id='rs_synthetic',summary=[],encrypted_content='synthetic-opaque'),
                dict(type='function_call',id='fc_synthetic',call_id='call_synthetic',name='search_evidence',arguments='{"artifact":"evtx","limit":1}',status='completed')]
        else:
            assert 'synthetic-opaque' in json.dumps(body['input'])
            assert any(item.get('type')=='function_call_output' and item['call_id']=='call_synthetic' for item in body['input'])
            output=[dict(type='message',id='msg_synthetic',role='assistant',status='completed',content=[dict(type='output_text',text='Synthetic baseline answer',annotations=[])])]
        return httpx.Response(200,request=req,json=dict(id='resp_synthetic',object='response',created_at=0,status='completed',
            model='gpt-6.2-sol',output=output,
            usage=dict(input_tokens=100,output_tokens=20,total_tokens=120,input_tokens_details=dict(cached_tokens=40),**({'output_tokens_details':dict(reasoning_tokens=reasoning)} if reasoning is not None else {}))))
    monkeypatch.setattr(httpx.Client,'send',lambda self,request,**kw:respond(request))
    client=openai.OpenAI(api_key='synthetic',http_client=httpx.Client(transport=httpx.MockTransport(respond)))
    class SDK:
        def completion(self,**kwargs):return litellm.completion(**kwargs,client=client)
    req=request();req['model']='gpt-6.2-sol';req['conversation']['reasoning_effort']='high'
    try:
        first=provider.generate(req,SDK())
        assert first['finish_reason']=='tool_calls' and first['tool_calls'][0]['name']=='search_evidence'
        req['messages']+=[provider.assistant_message(first),dict(role='tool',tool_call_id='call_synthetic',content='{"records":[]}')]
        result=provider.generate(req,SDK())
    finally:client.close()
    assert len(seen)==2 and result['text']=='Synthetic baseline answer'
    assert result['usage']['cached_input_tokens']==40
    assert result['usage'].get('reasoning_tokens')==reasoning

def test_metrics_no_provider_or_case_access(monkeypatch):
    from scripts import investigation_baseline_metrics as metrics
    stream=[dict(kind='authorization',data=dict(provider='openai',model='synthetic',source_ids=['s'],start='a',end='b')),
        dict(kind='provider_attempt',data={}),dict(kind='provider_response',data=dict(usage=dict(prompt_tokens=100,cached_input_tokens=40,completion_tokens=20,reasoning_tokens=12))),
        dict(kind='tool_attempt',data=dict(name='search_evidence')),dict(kind='tool_result',data=dict(name='search_evidence',duration_seconds=2,result=dict(next_offset=3))),
        dict(kind='terminal',data=dict(usage={},timing=dict(wall_seconds=5),termination='ANALYST_EXIT'))]
    monkeypatch.setattr(metrics,'events',lambda _:iter(stream))
    result=metrics.summarize('not-a-database',[2,.1,10])
    assert result['estimated_reported_token_cost_usd']==pytest.approx(.000324)
    assert result['evidence_search_seconds_reported']==2 and result['incomplete_search_pages']==1
