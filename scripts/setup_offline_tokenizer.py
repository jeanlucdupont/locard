"""Explicit public tokenizer-cache setup; default is read-only status. No inference."""
import argparse,hashlib,json,os,sys,tempfile,urllib.request
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
URL='https://openaipublic.blob.core.windows.net/encodings/o200k_base.tiktoken'
SHA256='446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d'

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--install',action='store_true',help='Explicitly download only the public checksum-pinned tokenizer asset')
    args=p.parse_args()
    root=os.environ.get('TIKTOKEN_CACHE_DIR',os.environ.get('DATA_GYM_CACHE_DIR',str(Path(tempfile.gettempdir())/'data-gym-cache')))
    if args.install:
        if not root:raise SystemExit('Tokenizer cache disabled by environment')
        with urllib.request.urlopen(URL,timeout=30) as response:raw=response.read(8*1024*1024+1)
        if len(raw)>8*1024*1024 or hashlib.sha256(raw).hexdigest()!=SHA256:raise SystemExit('Tokenizer size/checksum validation failed')
        Path(root).mkdir(parents=True,exist_ok=True)
        target=Path(root)/hashlib.sha1(URL.encode()).hexdigest()
        fd,name=tempfile.mkstemp(prefix='locard-tokenizer-',dir=root)
        try:
            with os.fdopen(fd,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
            os.replace(name,target)
        finally:
            if os.path.exists(name):os.unlink(name)
    from forensic_assistant.conversational_ai.resources import offline_encoding
    ready=offline_encoding() is not None
    print(json.dumps(dict(available=ready,mode='offline_o200k_approximation' if ready else 'conservative_utf8_byte_token_fallback',cache=root,download_attempted=args.install,provider_requests=0),indent=2))

if __name__=='__main__':main()
