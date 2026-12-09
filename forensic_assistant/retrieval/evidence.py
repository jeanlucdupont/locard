"""Unified bounded retrieval. Timeline rows are observations, not synthetic EVTX."""
import base64
import json
import ntpath
from forensic_assistant.artifacts.context import effective_context
from forensic_assistant.artifacts.paths import normalize_path
from forensic_assistant.correlation.models import get_event
from forensic_assistant.retrieval.queries import QueryResult, BoundedQueryResult, Queries, required_time, escape_like


def get_evidence(db, eid, raw=False):
    row = db.execute('SELECT * FROM evidence_records WHERE evidence_id=?', (eid,)).fetchone()
    if not row:
        raise ValueError('Evidence ID not found')
    record = dict(row)
    kind = record['source_type']
    ctx = effective_context(db, record)
    result = get_event(db, eid) if kind == 'evtx' else {
        'id': eid,
        'kind': record['artifact_type'],
        'timestamp_utc': None
    }
    result.update(
        evidence_id=eid,
        source_type=kind,
        source=dict(
            sha256=record['file_sha256'],
            source_file=record['source_file'],
            locator=json.loads(record['locator_json']),
            parser=record['parser_name'],
            parser_version=record['parser_version'],
            extractor_version=record['extractor_version']
        ),
        source_file=record['source_file'],
        file_sha256=record['file_sha256'],
        artifact_type=result.get('artifact_type') if kind == 'evtx' else record['artifact_type'],
        context=ctx,
        warnings=json.loads(record['warnings_json'])
    )
    if kind == 'evtx':
        from forensic_assistant.ingest.service import is_installation, fields
        if is_installation(result):
            result['service_installation'] = fields(result)
    result['source_locations'] = [r[0] for r in db.execute(
        'SELECT source_file FROM source_locations WHERE file_sha256=? ORDER BY source_file',
        (record['file_sha256'],)
    )]
    result['timestamps'] = [dict(r) for r in db.execute(
        'SELECT * FROM evidence_timestamps WHERE evidence_id=? ORDER BY slot',
        (eid,)
    )]
    result['objects'] = [dict(r) for r in db.execute(
        'SELECT * FROM evidence_objects WHERE evidence_id=? ORDER BY slot LIMIT 101',
        (eid,)
    )]
    result['objects_truncated'] = len(result['objects']) > 100
    result['objects'] = result['objects'][:100]
    result['host_key'] = ctx['hostname']
    result['hostname'] = result.get('hostname') or record['hostname'] or ctx['hostname']
    result['username'] = record['username'] or ctx['username']
    if kind == 'mft':
        acquisitions = []
        batch = 'r.batch_id' if db.execute('PRAGMA user_version').fetchone()[0] >= 4 else 'NULL AS batch_id'
        for run in db.execute(f'''SELECT r.id, {batch}, r.status, a.parameters_json
                                FROM ingestion_runs r JOIN artifact_runs a ON a.run_id=r.id
                                WHERE r.file_sha256=? AND a.source_type='mft'
                                AND json_type(a.parameters_json,'$.acquisition')='object'
                                ORDER BY r.id LIMIT 101''',
                              (record['file_sha256'],)):
            acquisition = json.loads(run['parameters_json']).get('acquisition')
            if acquisition:
                acquisitions.append(dict(run_id=run['id'], batch_id=run['batch_id'],
                                         status=run['status'], metadata=acquisition))
        if acquisitions:
            from forensic_assistant.artifacts.ntfs_acquisition import LIVE_LIMITATION
            result['source']['acquisitions'] = acquisitions[:100]
            result['source']['acquisitions_truncated'] = len(acquisitions) > 100
            result['warnings'].append(LIVE_LIMITATION)
        cols = '*' if raw else 'evidence_id,record_number,sequence_number,allocated,directory,file_size,base_record,base_sequence,record_size,attributes_json'
        detail = dict(db.execute('SELECT ' + cols + ' FROM mft_records WHERE evidence_id=?', (eid,)).fetchone())
        detail['names'] = [dict(r) for r in db.execute(
            'SELECT * FROM mft_names WHERE evidence_id=? ORDER BY slot',
            (eid,)
        )]
        result['observation'] = 'Filesystem metadata; timestamps do not establish a download or user action'
    elif kind == 'prefetch':
        cols = '*' if raw else 'evidence_id,executable,prefetch_identifier,run_count,format_version'
        detail = dict(db.execute('SELECT ' + cols + ' FROM prefetch_records WHERE evidence_id=?', (eid,)).fetchone())
        detail['references'] = [r[0] for r in db.execute(
            'SELECT path FROM prefetch_references WHERE evidence_id=? ORDER BY ordinal LIMIT 101',
            (eid,)
        )]
        detail['references_truncated'] = len(detail['references']) > 100
        detail['references'] = detail['references'][:100]
        detail['reference_count'] = db.execute(
            'SELECT count(*) FROM prefetch_references WHERE evidence_id=?',
            (eid,)
        ).fetchone()[0]
        detail['volumes'] = [dict(r) for r in db.execute(
            'SELECT * FROM prefetch_volumes WHERE evidence_id=? ORDER BY ordinal',
            (eid,)
        )]
        result['process_name'] = detail['executable']
        result['observation'] = 'Prefetch records execution timestamps; retained runs are incomplete'
    elif kind == 'registry':
        hive = dict(db.execute('SELECT * FROM registry_hives WHERE file_sha256=?', (record['file_sha256'],)).fetchone())
        if record['artifact_type'] == 'registry_key':
            detail = dict(db.execute('SELECT * FROM registry_keys WHERE evidence_id=?', (eid,)).fetchone())
            detail['value_ids'] = [r[0] for r in db.execute(
                'SELECT evidence_id FROM registry_values WHERE key_id=? ORDER BY evidence_id LIMIT 101',
                (eid,)
            )]
            detail['values_truncated'] = len(detail['value_ids']) > 100
            detail['value_ids'] = detail['value_ids'][:100]
            result['observation'] = 'Registry key last-write; not individual value creation'
        else:
            cols = '*' if raw else 'evidence_id,key_id,value_name,value_type,decoded_json,cell_offset'
            detail = dict(db.execute('SELECT ' + cols + ' FROM registry_values WHERE evidence_id=?', (eid,)).fetchone())
            detail['value_data'] = json.loads(detail.pop('decoded_json'))
            detail['key_path'] = db.execute(
                'SELECT key_path FROM registry_keys WHERE evidence_id=?',
                (detail['key_id'],)
            ).fetchone()[0]
            result['timestamps'] += [{**dict(r), 'inherited_from_key': True} for r in db.execute(
                'SELECT * FROM evidence_timestamps WHERE evidence_id=? ORDER BY slot COLLATE BINARY',
                (detail['key_id'],)
            )]
            result['supporting_evidence_ids'] = [detail['key_id']]
            result['observation'] = 'Registry value in snapshot; associated timestamp belongs to containing key'
            from forensic_assistant.artifacts.userassist import load, SLOT
            userassist = load(db, eid)
            if userassist:
                detail['userassist'] = userassist
                stamp = userassist.get('last_execution')
                if stamp and not any(t['slot'] == SLOT for t in result['timestamps']):
                    result['timestamps'].insert(0, dict(stamp, evidence_id=eid))
                result['observation'] = ('UserAssist control/special entry: ' if userassist['status'] == 'control' else
                                         'UserAssist application reference: ') + userassist['decoded_name']
        detail['hive'] = hive
        detail['views'] = [dict(r) for r in db.execute(
            'SELECT * FROM registry_views WHERE evidence_id=? ORDER BY extractor',
            (eid,)
        )]
    elif kind == 'defender':
        detail = json.loads(record['original_json'])
        if not raw:
            for key in ('raw_base64','group_key','group_id','normalization_history'):detail.pop(key,None)
        result['observation'] = 'Defender diagnostic observation, not complete endpoint telemetry or proof of maliciousness'
        result['process_name'] = next((f['value'] for f in detail['fields'] if f['name'] in ('ImagePath','Process')),None)
    elif kind == 'browser':
        detail = json.loads(record['original_json'])
        result['observation'] = 'Browser-recorded activity; not proof of reading a page, file execution, or binary identity'
    else:
        detail = None
    if detail:
        for k, v in list(detail.items()):
            if isinstance(v, bytes):
                detail[k] = {'encoding': 'base64', 'data': base64.b64encode(v).decode()}
        result['detail'] = detail
    if not raw:
        result.pop('raw_xml', None)
    times = [t['timestamp_utc'] for t in result['timestamps'] if t['timestamp_utc']]
    if kind == 'registry' and result.get('detail', {}).get('userassist'):
        # The established search summary remains containing-key LastWrite.
        times = [t['timestamp_utc'] for t in result['timestamps'] if t.get('inherited_from_key') and t['timestamp_utc']]
    if kind != 'evtx':
        result['timestamp_utc'] = min(times) if times else None
    return result


def same_host_window(anchor, stamp, seconds, *, direction='around'):
    """Shared temporal scope for around/investigate; source identity is not host identity."""
    from forensic_assistant.correlation.temporal import shift
    if len(anchor['context'].get('source_ids', [])) > 1:
        raise ValueError('Multiple source occurrences; cannot select an unambiguous source')
    if not anchor['host_key']:
        raise ValueError('Host context missing or conflicting; cannot select same-host temporal neighbors')
    if not 0 <= seconds <= 604800 or direction not in ('around', 'before', 'after'):
        raise ValueError('Invalid temporal window')
    return dict(start=shift(stamp, -seconds) if direction != 'after' else stamp,
                end=shift(stamp, seconds) if direction != 'before' else stamp,
                exclude_time=stamp if direction != 'around' else None,
                hostname=anchor['host_key'], strict_host=True)


class EvidenceQueries:
    def __init__(self, db, *, hydrate=None, profile=None):
        self.db = db
        self.hydrate = hydrate
        self.profile = profile

    def _where(
        self,
        *,
        artifact=None,
        evidence_id=None,
        evidence_kind=None,
        path=None,
        registry_key=None,
        registry_key_contains=None,
        value_name=None,
        value_name_contains=None,
        username=None,
        hostname=None,
        strict_host=False,
        process=None,
        process_exact=None,
        process_contains=None,
        event_id=None,
        ip=None,
        artifact_types=None,
        powershell=False,
        source_id=None,
        source_scope=None,
        url=None, url_contains=None, title=None, title_contains=None,
        download_path=None, download_path_contains=None, browser=None, profile=None, browser_kind=None,
        defender_text=None, defender_category=None, defender_action=None, defender_rule=None, defender_signature=None, defender_pid=None, defender_group=None
    ):
        clauses = []
        params = []
        if evidence_id is not None:
            clauses.append('e.evidence_id=?')
            params.append(evidence_id)
        from forensic_assistant.retrieval.browser_query import filters as browser_filters
        extra, values = browser_filters(artifact, url, url_contains, title, title_contains, download_path, download_path_contains, browser, profile, browser_kind)
        clauses.extend(extra)
        params.extend(values)
        if value_name is not None or value_name_contains is not None:
            if value_name is not None and value_name_contains is not None:
                raise ValueError('Exact and contains value-name filters are mutually exclusive')
            if artifact not in (None, 'registry'):
                raise ValueError('Value-name filters require --artifact registry or no --artifact')
            value = value_name if value_name is not None else value_name_contains
            if value_name_contains is not None and not value:
                raise ValueError('Registry value-name substring must not be empty')
            from forensic_assistant.artifacts.userassist import decoded_name
            self.db.create_function('locard_userassist_name', 2, decoded_name, deterministic=True)
            comparison = '= ? COLLATE NOCASE' if value_name is not None else "LIKE ? ESCAPE '!' COLLATE NOCASE"
            clauses.append("e.source_type='registry' AND EXISTS (SELECT 1 FROM registry_values v JOIN registry_keys k ON k.evidence_id=v.key_id "
                           "WHERE v.evidence_id=e.evidence_id AND (v.value_name " + comparison +
                           " OR locard_userassist_name(k.key_path,v.value_name) " + comparison + '))')
            params.extend([value if value_name is not None else '%' + escape_like(value) + '%'] * 2)
        if registry_key is not None or registry_key_contains is not None:
            if registry_key is not None and registry_key_contains is not None:
                raise ValueError('Exact and contains Registry key filters are mutually exclusive')
            if artifact not in (None, 'registry'):
                raise ValueError('Registry key filters require --artifact registry or no --artifact')
            value = registry_key if registry_key is not None else registry_key_contains
            if registry_key_contains is not None and not value:
                raise ValueError('Registry key substring must not be empty')
            comparison = 'k.key_path = ? COLLATE NOCASE' if registry_key is not None else "k.key_path LIKE ? ESCAPE '!' COLLATE NOCASE"
            # Select matching keys once using registry_path, then their indexed values.
            # Preserve both key and value identities and the established NOCASE semantics.
            clauses.append("e.source_type='registry' AND e.evidence_id IN (SELECT k.evidence_id FROM registry_keys k WHERE " + comparison +
                           " UNION SELECT v.evidence_id FROM registry_keys k JOIN registry_values v ON v.key_id=k.evidence_id WHERE " + comparison + ')')
            params.extend([value if registry_key is not None else '%' + escape_like(value) + '%'] * 2)
        from forensic_assistant.artifacts.defender_query import filters as defender_filters
        extra,values=defender_filters(artifact,defender_text,defender_category,defender_action,defender_rule,defender_signature,defender_pid,defender_group)
        clauses.extend(extra);params.extend(values)
        schema4 = self.db.execute('PRAGMA user_version').fetchone()[0] in (4, 5)
        if source_id or (schema4 and source_scope is not None):
            from forensic_assistant.database.sources import record_membership, current, require4
            # Use the same canonical membership relation at its natural key.
            # Expanding file membership to every record is unnecessary for a
            # known non-browser family; browsers must retain occurrence scope.
            key='evidence_id'
            if artifact=='browser' and self.db.execute('PRAGMA user_version').fetchone()[0]==5:
                from forensic_assistant.database.browser import MEMBERSHIP
            elif artifact in ('evtx','mft','prefetch','registry','defender'):
                from forensic_assistant.database.sources import MEMBERSHIP
                key='file_sha256'
            else:MEMBERSHIP = record_membership(self.db)
            require4(self.db)
            if source_id:
                current(self.db, source_id)
                clauses.append('e.'+key+' IN (SELECT '+key+' FROM (' + MEMBERSHIP + ') WHERE source_id=?)')
                params.append(source_id)
            if source_scope is not None:
                if source_scope:
                    clauses.append('(SELECT count(*) FROM (' + MEMBERSHIP + ') WHERE '+key+'=e.'+key+')=1 AND e.'+key+' IN (SELECT '+key+' FROM (' + MEMBERSHIP + ') WHERE source_id=?)')
                    params.append(source_scope)
                else:
                    clauses.append('NOT EXISTS (SELECT 1 FROM (' + MEMBERSHIP + ') WHERE '+key+'=e.'+key+')')
        if schema4:
            # Parameterized SQL calls a read-only resolver shared with hydration.
            # Bounded to this query registration; never retain source revisions
            # across searches. Repeated rows/counts share one context lookup.
            from functools import lru_cache

            @lru_cache(maxsize=512)
            def resolved_context(sha, host, user):
                return effective_context(self.db, dict(file_sha256=sha, hostname=host, username=user,
                                                       source_type='browser' if sha.startswith('BROWSER:') else None, evidence_id=sha))

            def context_value(sha, host, user, key):
                return resolved_context(sha, host, user).get(key)
            self.db.create_function('locard_context', 4, context_value)
        # Explicit CLI search policy; existing process callers retain their contract.
        if sum(v is not None for v in (process, process_exact, process_contains)) > 1:
            raise ValueError('Exact and partial process filters are mutually exclusive')
        if process_exact is not None or process_contains is not None:
            from forensic_assistant.retrieval.process_names import predicate
            value = process_exact if process_exact is not None else process_contains
            if not value.strip():
                raise ValueError('Process search must not be empty')
            if process_exact is not None and ntpath.dirname(value):
                process = value  # Preserve existing full-path/volume assertion matching.
            else:
                clause, values = predicate(value, contains=process_contains is not None)
                clauses.append(clause)
                params.extend(values)
        if artifact:
            if artifact not in ('evtx', 'mft', 'prefetch', 'registry', 'browser', 'defender'):
                raise ValueError('Unknown artifact source')
            clauses.append('e.source_type=?')
            params.append(artifact)
        if evidence_kind:
            clauses.append('e.artifact_type=?')
            params.append(evidence_kind)
        if hostname:
            from forensic_assistant.database.context import host_key
            if schema4:
                if strict_host:
                    clauses.append("locard_context(CASE WHEN e.source_type='browser' THEN e.evidence_id ELSE e.file_sha256 END,e.hostname,e.username,'hostname')=?")
                    params.append(host_key(hostname))
                else:
                    from forensic_assistant.database.sources import MEMBERSHIP
                    clauses.append('''((e.source_type='browser' AND locard_context(e.evidence_id,e.hostname,e.username,'hostname')=?) OR (e.source_type<>'browser' AND (e.hostname=? OR e.file_sha256 IN (SELECT file_sha256 FROM source_contexts WHERE hostname=?) OR
                        e.file_sha256 IN (SELECT m.file_sha256 FROM (''' + MEMBERSHIP + ''') m JOIN source_assertions a USING(source_id)
                        WHERE a.hostname=? AND NOT EXISTS (SELECT 1 FROM source_assertions n WHERE n.supersedes=a.assertion_id)))))''')
                    params.extend([host_key(hostname)] * 4)
            else:
                clauses.append('(e.hostname=? OR e.file_sha256 IN (SELECT file_sha256 FROM source_contexts WHERE hostname=?))')
                params.extend([host_key(hostname)] * 2)
            if strict_host and not schema4:
                clauses.append('(e.hostname IS NULL OR e.hostname=?) AND NOT EXISTS (SELECT 1 FROM source_contexts c WHERE c.file_sha256=e.file_sha256 AND c.hostname IS NOT NULL AND c.hostname<>?)')
                params.extend([host_key(hostname)] * 2)
        if username:
            suffix = '%\\' + escape_like(username) if '\\' not in username and '@' not in username else escape_like(username)
            extra = " OR locard_context(CASE WHEN e.source_type='browser' THEN e.evidence_id ELSE e.file_sha256 END,e.hostname,e.username,'username')=? COLLATE NOCASE OR locard_context(CASE WHEN e.source_type='browser' THEN e.evidence_id ELSE e.file_sha256 END,e.hostname,e.username,'username') LIKE ? ESCAPE '!' COLLATE NOCASE" if schema4 else ''
            clauses.append("""(e.username=? COLLATE NOCASE OR e.username LIKE ? ESCAPE '!' COLLATE NOCASE OR (e.source_type<>'browser' AND e.file_sha256 IN (SELECT file_sha256 FROM source_contexts WHERE username=? COLLATE NOCASE OR username LIKE ? ESCAPE '!' COLLATE NOCASE))""" + extra + ')')
            params.extend([username, suffix, username, suffix])
            if schema4:
                params.extend([username, suffix])
        for value, is_process in ((path, False), (process, True)):
            if not value:
                continue
            p = normalize_path(value)
            role = " AND o.role IN ('process_image','executable_name','executable_path_candidate','file_path','filename','persistence_target')" if is_process else ''
            if is_process and process_exact is not None:
                # A Prefetch candidate path must identify its represented executable.
                role += " AND (e.source_type<>'prefetch' OR (o.role='executable_path_candidate' AND o.basename IN (SELECT i.basename FROM evidence_objects i WHERE i.evidence_id=e.evidence_id AND i.role='executable_name')))"
            if ntpath.dirname(value):
                # A volume root is a validated drive letter. This indexed superset
                # narrows object candidates; the original context predicate below
                # still decides exact eligibility, including conflicts/uncertainty.
                normalized=p['normalized']
                candidates=[normalized]
                if len(normalized)>2 and normalized[1]==':':candidates.append(normalized[2:])
                clauses.append('e.evidence_id IN (SELECT evidence_id FROM evidence_objects WHERE normalized IN ('+','.join('?' for _ in candidates)+'))')
                params.extend(candidates)
                volume = "lower(locard_context(CASE WHEN e.source_type='browser' THEN e.evidence_id ELSE e.file_sha256 END,e.hostname,e.username,'volume_root'))||o.normalized=?" if schema4 else "EXISTS (SELECT 1 FROM source_contexts c WHERE c.file_sha256=e.file_sha256 AND lower(c.volume_root)||o.normalized=? AND NOT EXISTS (SELECT 1 FROM source_contexts x WHERE x.file_sha256=e.file_sha256 AND x.volume_root<>c.volume_root))"
                clauses.append("EXISTS (SELECT 1 FROM evidence_objects o WHERE o.evidence_id=e.evidence_id AND (o.normalized=? OR (o.path_kind='volume_relative' AND " + volume + "))" + role + ')')
                params.extend([p['normalized']] * 2)
            else:
                clauses.append('EXISTS (SELECT 1 FROM evidence_objects o WHERE o.evidence_id=e.evidence_id AND o.basename=?' + role + ')')
                params.append(p['basename'])
        if any((event_id is not None, ip, artifact_types is not None, powershell)):
            # Keep original EVTX filtering semantics and fixed parameterized predicates.
            sub = []
            values = []
            if event_id is not None:
                sub.append('v.event_id=?')
                values.append(event_id)
            if ip:
                import ipaddress
                from forensic_assistant.retrieval.queries import _ip_equal
                ipaddress.ip_address(ip)
                self.db.create_function('ip_equal', 2, _ip_equal, deterministic=True)
                sub.append('(ip_equal(v.source_ip,?) OR ip_equal(v.destination_ip,?))')
                values.extend([ip, ip])
            if artifact_types is not None:
                sub.append('v.id IN (SELECT evidence_id FROM event_context WHERE kind IN (' + ','.join('?' for _ in artifact_types) + '))' if artifact_types else '0')
                values.extend(artifact_types)
            if powershell:
                sub.append("(v.artifact_type='powershell' OR lower(v.process_name) IN ('powershell.exe','pwsh.exe') OR lower(v.process_name) LIKE '%\\powershell.exe' OR lower(v.process_name) LIKE '%\\pwsh.exe')")
            clauses.append('EXISTS (SELECT 1 FROM events v WHERE v.id=e.evidence_id AND ' + ' AND '.join(sub) + ')')
            params.extend(values)
        return clauses, params

    def search(
        self,
        *,
        start=None,
        end=None,
        exclude_time=None,
        nearest_to=None,
        limit=100,
        offset=0,
        timeline=False,
        temporal_order='asc',
        raw=False,
        require_complete=False,
        exact_count=True,
        **filters
    ):
        if temporal_order not in ('asc','desc') or temporal_order!='asc' and not timeline:raise ValueError('Invalid temporal order')
        if require_complete and not exact_count:raise ValueError('Complete display requires exact counting')
        if filters.get('object_basename') is not None:
            if timeline or nearest_to or exclude_time or require_complete or offset or raw:
                raise ValueError('Object discovery requires bounded explicit search')
            from .object_discovery import search
            return search(self,start=start,end=end,limit=limit,**filters)
        if filters.get('evtx_text') is not None:
            if timeline or nearest_to or exclude_time or require_complete:
                raise ValueError('EVTX content search is only available through explicit search')
            from .evtx_content import search
            return search(self, start=start, end=end, limit=limit, offset=offset, raw=raw, **filters)
        if any(filters.get(k) is not None for k in ('evtx_match', 'evtx_after')):
            raise ValueError('EVTX match/continuation requires --evtx-text')
        for key in ('evtx_text', 'evtx_match', 'evtx_after'):
            filters.pop(key, None)
        if not 1 <= limit <= 10000 or offset < 0:
            raise ValueError('Invalid pagination bounds')
        start = required_time(start) if start else None
        end = required_time(end) if end else None
        if start and end and start > end:
            raise ValueError('Start must not follow end')
        if timeline and filters.get('hostname'):
            filters['strict_host'] = True
        import time
        scope_started=time.monotonic()
        clauses, params = self._where(**filters)
        if self.profile is not None:self.profile.append(dict(phase='scope_query_construction',seconds=time.monotonic()-scope_started))
        prefix = '';prefix_params=[]
        timestamp_table = 'evidence_timestamps'
        if (timeline or start or end or exclude_time) and filters.get('artifact') in (None, 'registry'):
            from forensic_assistant.artifacts.userassist import timeline_cte
            selective=not timeline and any(filters.get(k) is not None for k in ('evidence_id','registry_key','registry_key_contains','value_name','value_name_contains'))
            candidate_sql=('SELECT e.evidence_id FROM evidence_records e WHERE '+' AND '.join(clauses)) if selective else None
            prefix = timeline_cte(self.db,candidate_sql=candidate_sql)
            if selective:prefix_params=list(params)
            timestamp_table = 'locard_times'
        timeclauses = []
        tp = []
        if start:
            timeclauses.append('t.timestamp_utc>=?')
            tp.append(start)
        if end:
            timeclauses.append('t.timestamp_utc<=?')
            tp.append(end)
        if exclude_time:
            timeclauses.append('t.timestamp_utc<>?')
            tp.append(exclude_time)
        if timeline:
            # Drive derived windows from their bounded timestamps before resolving
            # host/source context; otherwise SQLite can hydrate an entire hive first.
            source = (timestamp_table + ' t CROSS JOIN evidence_records e ON e.evidence_id=t.evidence_id'
                      if prefix else 'evidence_timestamps t CROSS JOIN evidence_records e USING(evidence_id)')
            clauses += ['t.timestamp_utc IS NOT NULL', *timeclauses]
            params += tp
            fields = 'e.evidence_id,t.slot,t.timestamp_utc'
            order = 't.timestamp_utc'+(' DESC' if temporal_order=='desc' else '')+',e.evidence_id,t.slot'
        else:
            source = 'evidence_records e'
            fields = 'e.evidence_id'
            if timeclauses:
                # Ordinary values borrow key context; UserAssist also has an internal time.
                # Build the bounded ID set once, rather than re-running the derived
                # UserAssist timeline in a correlated EXISTS for every evidence row.
                bounded = ' FROM ' + timestamp_table + ' t WHERE ' + ' AND '.join(timeclauses)
                inherited = (' FROM ' + timestamp_table + ' t CROSS JOIN registry_values v '
                             'ON v.key_id=t.evidence_id WHERE ' + ' AND '.join(timeclauses))
                if filters.get('artifact')=='mft' and filters.get('evidence_id') is None:
                    clauses.append('e.evidence_id IN (SELECT t.evidence_id'+bounded+')')
                    params += tp
                elif filters.get('artifact') in ('browser','evtx','prefetch','defender','mft'):
                    clauses.append('EXISTS (SELECT 1 FROM evidence_timestamps t WHERE t.evidence_id=e.evidence_id AND '+' AND '.join(timeclauses)+')')
                    params += tp
                elif any(filters.get(k) is not None for k in ('evidence_id','registry_key','registry_key_contains','value_name','value_name_contains')):
                    # Exact-ID authorization/rehydration must not materialize the
                    # entire case time window for each individual inspection.
                    condition=' AND '.join(timeclauses)
                    clauses.append('(EXISTS (SELECT 1 FROM '+timestamp_table+' t WHERE t.evidence_id=e.evidence_id AND '+condition+') OR '
                                   'EXISTS (SELECT 1 FROM registry_values v JOIN '+timestamp_table+' t ON t.evidence_id=v.key_id '
                                   'WHERE v.evidence_id=e.evidence_id AND '+condition+'))')
                    params += [*tp,*tp]
                else:
                    source = ('(SELECT t.evidence_id' + bounded + ' UNION SELECT v.evidence_id' + inherited +
                              ') selected CROSS JOIN evidence_records e ON e.evidence_id=selected.evidence_id')
                    params = [*tp, *tp, *params]
            # Preserve search order across old cases and new ingestion; the added
            # internal slot must not silently become a new default ranking signal.
            order_time = "(SELECT min(timestamp_utc) FROM evidence_timestamps WHERE evidence_id=e.evidence_id AND slot<>'UserAssist.LastExecution')"
            order = order_time + ' IS NULL,' + order_time + ',e.evidence_id'
        where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
        import time
        def execute(phase,sql,values):
            started=time.monotonic()
            rows=self.db.execute(sql,values).fetchall()
            if self.profile is not None:
                self.profile.append(dict(phase=phase,seconds=time.monotonic()-started,
                    sql=sql,plan=[tuple(r) for r in self.db.execute('EXPLAIN QUERY PLAN '+sql,values)]))
            return rows
        total = execute('exact_count',prefix+'SELECT count(*) FROM '+source+where,[*prefix_params,*params])[0][0] if exact_count else None
        if require_complete and (offset or total > limit):
            raise ValueError('Too many timeline observations for text display (10,000 safety bound). '
                             'Narrow the time range, add filters, or use JSON/raw observation pagination')
        order_params = []
        if nearest_to and timeline:
            from forensic_assistant.correlation.models import time_ns
            self.db.create_function(
                'locard_distance',
                2,
                lambda a,
                b: str(abs(time_ns(a) - time_ns(b))).zfill(30),
                deterministic=True
            )
            order = 'locard_distance(t.timestamp_utc,?),' + order
            order_params = [nearest_to]
        rows = execute('page_selection',
            prefix + 'SELECT ' + fields + ' FROM ' + source + where + ' ORDER BY ' + order + ' LIMIT ? OFFSET ?',
            [*prefix_params,*params, *order_params, limit if exact_count else limit+1, offset]
        )
        has_more=len(rows)>limit
        rows=rows[:limit]
        hydration_started=time.monotonic()
        records = []
        text_evidence = {}
        for row in rows:
            if self.hydrate is not None:
                # An invocation-owned loader may retain canonical evidence across
                # correlation, temporal selection and final assembly.
                eid=row['evidence_id']
                if timeline and self.db.in_transaction:
                    if eid not in text_evidence:text_evidence[eid]=self.hydrate(eid)
                    e=dict(text_evidence[eid])
                else:e = dict(self.hydrate(eid))
            elif require_complete or (timeline and self.db.in_transaction):
                # Text windows may include many slots from one MFT record.
                # Hydrate once and share unchanged detail/timestamp structures.
                eid = row['evidence_id']
                if eid not in text_evidence:
                    text_evidence[eid] = get_evidence(self.db, eid, raw)
                e = dict(text_evidence[eid])
            else:
                e = get_evidence(self.db, row['evidence_id'], raw)
            if timeline:
                stamp = next(t for t in e['timestamps'] if t['slot'] == row['slot'])
                e.update(
                    timestamp_utc=row['timestamp_utc'],
                    timestamp=stamp,
                    timeline_id=e['id'] + ':Timestamp:' + row['slot']
                )
            records.append(e)
        if self.profile is not None:self.profile.append(dict(phase='hydration',seconds=time.monotonic()-hydration_started))
        return QueryResult(records,total,limit,offset) if exact_count else BoundedQueryResult(records,limit,offset,has_more)

    def complete_timeline(self, *, around=None, minutes=5, **filters):
        """Bounded complete text window; count and hydration share a read snapshot.

        No per-group queries or changes to ordinary observation pagination.
        A savepoint also preserves an existing caller-owned transaction.
        """
        self.db.execute('SAVEPOINT locard_mft_text_window')
        try:
            options = dict(filters, limit=10000, offset=0, require_complete=True)
            if around:
                return self.timeline_around(around, minutes, **options)
            return self.search(timeline=True, **options)
        finally:
            self.db.execute('RELEASE locard_mft_text_window')

    def timeline_around(self, stamp, minutes=5, **kwargs):
        from forensic_assistant.correlation.temporal import shift
        if not 0 <= minutes <= 525600:
            raise ValueError('Invalid timeline minutes')
        stamp = required_time(stamp)
        return self.search(start=shift(stamp, -minutes * 60), end=shift(stamp, minutes * 60), timeline=True, **kwargs)
