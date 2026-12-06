"""Mock by default. --live explicitly permits two harmless local inference calls."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts.diagnose_local_provider import MockEndpoint,wire,fixture_tokens,fixture_prompt,tokenization_probe,successful
from forensic_assistant.ai.backend import ModelBackend

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--live',action='store_true');p.add_argument('--endpoint',default='http://127.0.0.1:8080')
    p.add_argument('--model',default='locard-local');p.add_argument('--context',type=int,default=32768)
    p.add_argument('--timeout',type=int,default=600);p.add_argument('--output-tokens',type=int,default=2048)
    args=p.parse_args()
    def run(client):return tokenization_probe(client,args.timeout,args.output_tokens,tool_padding=22000)
    try:
        if args.live:
            result=run(ModelBackend.local_conversation(args.endpoint,args.model,args.context))
        else:
            def respond(body):
                n=fixture_tokens(fixture_prompt(body))
                return wire(dict(text='Synthetic acknowledgement; no forensic analysis.',tool_calls=[],finish_reason='stop',usage=dict(prompt_tokens=n,completion_tokens=5,total_tokens=n+5),cost=None))
            with MockEndpoint(respond,tokenizer=True) as server:
                result=run(ModelBackend.local_conversation(server.endpoint,'synthetic',args.context))
                result['mock_inference_requests']=len(server.calls)
        result.setdefault('checks',{})['no_unexpected_tool_requests']=all(not row.get('unexpected_tool_calls',False) for row in result.get('rows',[]))
        result.update(actual_local_inference=args.live,forensic_evidence=False,paid_requests=0,
            timing_limitation='Inference seconds include transport. Server prompt/generation timings are not exposed by the existing normalized response; inspect server log timings separately.',
            server_identity_note='Measurements contain a hash of props, not an attestation of GPU offload or model-file identity.')
    except Exception as exc:result=dict(error=getattr(exc,'category',type(exc).__name__),actual_local_inference=args.live,paid_requests=0)
    print(json.dumps(result,indent=2));return 0 if successful(result) else 1

if __name__=='__main__':raise SystemExit(main())
