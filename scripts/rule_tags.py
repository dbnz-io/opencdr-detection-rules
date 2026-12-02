"""Optional rule taxonomy validation. No runtime matching/deployment behavior."""
import json
from pathlib import Path
import re

CATEGORIES = ('cloud', 'service', 'tactic', 'other')
# MITRE Enterprise tactic snapshot checked 2026-12-02, including Defense Impairment.
TACTICS = {
    'TA0043': 'Reconnaissance', 'TA0042': 'Resource Development',
    'TA0001': 'Initial Access', 'TA0002': 'Execution', 'TA0003': 'Persistence',
    'TA0004': 'Privilege Escalation', 'TA0005': 'Stealth',
    'TA0112': 'Defense Impairment', 'TA0006': 'Credential Access',
    'TA0007': 'Discovery', 'TA0008': 'Lateral Movement', 'TA0009': 'Collection',
    'TA0011': 'Command and Control', 'TA0010': 'Exfiltration', 'TA0040': 'Impact',
}

def validate_tags(rule):
    if 'tags' not in rule:
        return
    tags = rule['tags']
    if not isinstance(tags, dict) or set(tags) - set(CATEGORIES):
        raise ValueError('tags must be an object containing only cloud/service/tactic/other')
    for category, values in tags.items():
        if not isinstance(values, list) or len(values) > 16:
            raise ValueError(f'tags.{category} must be an array with at most 16 values')
        for value in values:
            if not isinstance(value, str) or not value or value != value.strip() or len(value) > 64 or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value):
                raise ValueError(f'tags.{category} values must be trimmed nonempty strings up to 64 characters, without controls')
            if category in ('cloud','service') and not re.fullmatch(r'[a-z0-9][a-z0-9-]*', value):
                raise ValueError(f'tags.{category} values must be lowercase slugs')
            if category == 'tactic' and value not in TACTICS:
                raise ValueError(f'Unknown MITRE tactic ID {value}')
        if len(values) != len({value.lower() for value in values}):
            raise ValueError(f'tags.{category} values must be unique')

if __name__ == '__main__':
    count = 0
    for folder in ('cloudtrail','guardduty','correlation'):
        for path in sorted((Path(__file__).resolve().parents[1] / folder).glob('*.json')):
            try:
                validate_tags(json.loads(path.read_text()))
            except ValueError as error:
                raise SystemExit(f'{path}: {error}')
            count += 1
    print(f'Optional tags valid for {count} detection rules.')
