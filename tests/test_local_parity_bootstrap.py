"""Synthetic family bootstrap, with no real provider/model requests."""
import pytest
from test_local_context import measured,messages,run
from forensic_assistant.conversational_ai import local_context as ctx
from forensic_assistant.conversational_ai.local import configuration
from forensic_assistant.conversational_ai.contracts import catalog

def ready():return ctx.ContextMeter(configuration('http://127.0.0.1:1','synthetic'),'s')

def initial(meter):
    value=run(meter,messages());assert value['method']=='byte_fallback'
    result=meter.observe(value,{'prompt_tokens':value['input_tokens']})
    assert result['difference']==0 and result['verified_for_family']

def test_first_tool_request_provisional_then_exact(measured):
    meter=ready();initial(meter);candidate=messages(22000,True)
    result=run(meter,candidate)
    assert result['request_bytes']>32768 and result['input_tokens']<12000
    assert result['fits'] and result['method']=='template_tokenizer_provisional'
    assert result['parity']=='provisional_initial_parity' and 'tools' not in meter.parity
    assert result['template_margin']==2048+(result['input_tokens']+4)//5
    assert meter.receipt(meter.config,candidate,catalog(),2048,'auto')
    assert meter.observe(result,{'prompt_tokens':result['input_tokens']})['verified_for_family']
    assert run(meter,candidate)['method']=='template_tokenizer'
    assert all(p in ('/props','/apply-template','/tokenize') for p,b in measured)

@pytest.mark.parametrize('change',['model','template','tools','output','choice'])
def test_incompatible_representation_cannot_borrow_initial_parity(measured,monkeypatch,change):
    meter=ready();initial(meter);tools=catalog();output=2048;choice='auto'
    if change=='model':meter.config['model']='other'
    elif change=='tools':tools=tools[:-1]
    elif change=='output':output=1024
    elif change=='choice':choice='none'
    else:
        original=ctx.auxiliary
        def different(*a):
            result=original(*a)
            if a[1]=='/props':result['chat_template']='different template'
            return result
        monkeypatch.setattr(ctx,'auxiliary',different)
    value=meter.measure(messages(22000,True),tools,output,262144,10,lambda *a:None,choice)
    assert value['method']=='byte_fallback' and not value['fits'] and not meter.parity

def test_overflow_disagreement_and_byte_cap(measured):
    meter=ready();initial(meter)
    assert run(meter,messages(100000,True))['reason']=='model_tokens'
    assert run(meter,messages(22000,True),limit=20000)['reason']=='request_bytes'
    value=run(meter,messages(22000,True));assert value['fits']
    result=meter.observe(value,{'prompt_tokens':value['input_tokens']+1})
    assert result['capability']=='parity_mismatch' and meter.disabled
    assert meter.receipt(meter.config,messages(22000,True),catalog(),2048,'auto') is None
    assert not run(meter,messages(22000,True))['fits']

def test_old_measurement_cannot_establish_new_identity(measured):
    meter=ready();old=run(meter,messages());meter.config['model']='other'
    run(meter,messages())
    meter.observe(old,{'prompt_tokens':old['input_tokens']})
    assert not meter.parity

def test_provisional_receipt_dispatch_and_no_reuse(measured,monkeypatch):
    from forensic_assistant.conversational_ai import local
    from test_conversational_ai import reply
    meter=ready();initial(meter);candidate=messages(22000,True)
    assert run(meter,candidate)['method']=='template_tokenizer_provisional'
    calls=[]
    monkeypatch.setattr(local,'run_client',lambda request,timeout:calls.append(request) or reply('Synthetic acknowledgement.'))
    local.dispatch(meter.config,candidate,catalog(),10,2048,measurement=meter)
    assert len(calls)==1 and calls[0]['messages']==candidate and meter.last is None
    from forensic_assistant.ai.provider_diagnostics import ProviderFailure
    with pytest.raises(ProviderFailure):local.dispatch(meter.config,candidate,catalog(),10,2048,measurement=meter)
    assert len(calls)==1

def test_missing_tool_argument_rendering_retains_fallback(measured,monkeypatch):
    original=ctx.auxiliary
    def omitted(*a):
        result=original(*a)
        if a[1]=='/apply-template':result['prompt']=result['prompt'].replace('LOCARD_ARGUMENT_SENTINEL','')
        return result
    monkeypatch.setattr(ctx,'auxiliary',omitted)
    meter=ready();value=run(meter,messages(22000,True))
    assert value['method']=='byte_fallback' and not value['fits'] and meter.disabled
