"""Export a pinned, lossless source catalog from committed Git blobs.

Writes JSON to stdout only. No network, AWS calls, imports or runtime mutations.
A consumer must verify the approved repository/commit and each raw SHA-256 before
using document bytes. This descriptor is discovery evidence, not deployment authority.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess

REPOSITORY = 'https://github.com/dbnz-io/opencdr-detection-rules'
SOURCE_FOLDERS = ('cloudtrail', 'guardduty', 'correlation', 'lists')
MAX_DOCUMENT_BYTES = 65536


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args], stderr=subprocess.PIPE)


def unique_object(pairs):
    value = {}
    for key, child in pairs:
        if key in value:
            raise ValueError(f'Duplicate JSON key: {key}')
        value[key] = child
    return value


def dependency_review(document):
    references = set()
    selectors = []
    conditions = document.get('signal_conditions' if document.get('rule_kind') == 'correlation' else 'conditions', [])
    for condition in conditions:
        if condition.get('op') in ('in_list', 'not_in_list') and isinstance(condition.get('list_id'), str):
            references.add(('list', condition['list_id']))
        if document.get('rule_kind') == 'correlation' and condition.get('field') == 'rule_id':
            values = condition.get('value')
            if condition.get('op') == 'equals' and isinstance(values, str):
                references.add(('signal', values))
            elif condition.get('op') == 'in' and isinstance(values, list) and all(isinstance(v, str) for v in values):
                references.update(('signal', value) for value in values)
            else:
                selectors.append(condition)
    if document.get('rule_kind') == 'correlation' and not any(kind == 'signal' for kind, _ in references):
        # Generic category/actor predicates cannot be safely converted to guessed pins.
        selectors = conditions
    return {'references': [{'kind': kind, 'runtime_id': runtime_id} for kind, runtime_id in sorted(references)],
            'dynamic_signal_selection': selectors}


def build_catalog(root, commit):
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('commit must be a full lowercase 40-character Git commit SHA')
    remote = git(root, 'remote', 'get-url', 'origin').decode().strip()
    if remote not in (REPOSITORY, REPOSITORY + '.git', 'git@github.com:dbnz-io/opencdr-detection-rules.git'):
        raise ValueError('Catalog origin must be the approved OpenCDR detection repository')
    resolved = git(root, 'rev-parse', '--verify', commit + '^{commit}').decode().strip()
    if resolved != commit:
        raise ValueError('commit identity mismatch')
    listing = git(root, 'ls-tree', '-r', '-z', commit, '--', *SOURCE_FOLDERS)
    entries = []
    seen = set()
    for item in listing.split(b'\0'):
        if not item:
            continue
        meta, encoded_path = item.split(b'\t', 1)
        mode, kind, _ = meta.decode().split()
        path = encoded_path.decode('utf-8')
        parts = PurePosixPath(path).parts
        if not path.endswith('.json'):
            continue
        if mode not in ('100644', '100755') or kind != 'blob' or '..' in parts or PurePosixPath(path).is_absolute():
            raise ValueError(f'Unsafe catalog path: {path}')
        raw = git(root, 'show', commit + ':' + path)
        if len(raw) > MAX_DOCUMENT_BYTES:
            raise ValueError(f'Catalog document exceeds {MAX_DOCUMENT_BYTES} bytes: {path}')
        document = json.loads(raw, object_pairs_hook=unique_object, parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f'Invalid JSON constant: {value}')))
        if not isinstance(document, dict):
            raise ValueError(f'Catalog document must be an object: {path}')
        document_kind = 'list' if 'list_id' in document else document.get('rule_kind')
        runtime_id = document.get('list_id') if document_kind == 'list' else document.get('rule_id')
        if document_kind not in ('signal', 'correlation', 'list') or not isinstance(runtime_id, str) or not runtime_id:
            raise ValueError(f'Invalid catalog identity: {path}')
        identity = (document_kind, runtime_id)
        if identity in seen:
            raise ValueError(f'Duplicate catalog identity: {identity}')
        seen.add(identity)
        entries.append({'kind': document_kind, 'runtime_id': runtime_id, 'path': path,
            'upstream_sha256': hashlib.sha256(raw).hexdigest(), 'document': document,
            'dependency_review': dependency_review(document)})
    if not entries:
        raise ValueError('No catalog entries at this commit')
    entries.sort(key=lambda entry: entry['path'])
    catalog = {'schema_version': '1.0.0', 'repository': REPOSITORY, 'commit': commit, 'entries': entries}
    catalog['catalog_sha256'] = hashlib.sha256(json.dumps(catalog, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
    return catalog


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--commit', required=True, help='Exact immutable 40-character commit SHA')
    args = parser.parse_args()
    try:
        result = build_catalog(Path(__file__).resolve().parents[1], args.commit)
    except (ValueError, UnicodeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'Catalog export failed: {error}\n')
    print(json.dumps(result, indent=2, ensure_ascii=False))
