"""Explicit cloud request envelope; local and legacy protocols remain separate."""
CLOUD_DEFAULT=1024*1024
CLOUD_MAX=2*1024*1024
TRANSPORT_MAX=3*1024*1024
PROFILE='cloud-context-v2'

def event_limit(manifest,kind):
    if manifest.get('engine')=='conversational-v1' and manifest.get('request_profile')==PROFILE and kind=='provider_attempt':return TRANSPORT_MAX
    return 600*1024
