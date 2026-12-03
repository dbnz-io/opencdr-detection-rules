import json
from pathlib import Path
import sys
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT / 'scripts'))
from rule_tags import validate_tags

class OptionalTagContract(unittest.TestCase):
    def test_untagged_and_empty_are_valid(self):
        for rule in ({}, {'tags':{}}, {'tags':{'cloud':[],'service':[],'tactic':[],'other':[]}}):
            with self.subTest(rule=rule): validate_tags(rule)

    def test_optional_categories_and_freeform(self):
        validate_tags({'tags':{'cloud':['aws'],'service':['rds'],'tactic':['TA0009'], 'other':['Customer data leakage','Finance / PII']}})
        validate_tags({'tags':{'other':['Customer tag']}})

    def test_invalid_contracts_rejected(self):
        for tags in [None, [], 'aws', {'unknown':[]}, {'cloud':'aws'}, {'cloud':['AWS']}, {'service':[' rds']}, {'other':['']}, {'other':['line\nbreak']}, {'other':[4]}, {'other':['a']*2}, {'other':['PII','pii']}, {'other':['x\x85y']}, {'other':['x'*65]}, {'other':[str(x) for x in range(17)]}, {'tactic':['Exfiltration']}, {'tactic':['TA9999']}]:
            with self.subTest(tags=tags), self.assertRaises(ValueError): validate_tags({'tags':tags})

    def test_runtime_catalog_annotated_and_valid(self):
        paths=[p for folder in ('cloudtrail','guardduty','correlation') for p in (ROOT / folder).glob('*.json') if int(p.name[:3]) in range(1,36)]
        expected = {f'{number:03}' for number in range(1,36)} - {'008'}
        self.assertEqual({path.name[:3] for path in paths}, expected)
        for path in paths:
            with self.subTest(path=path.name):
                rule=json.loads(path.read_text());validate_tags(rule)
                # Annotation completeness applies to the reviewed baseline only.
                # Future customer rules may omit tags entirely.
                if int(path.name[:3]) not in range(1,36):
                    continue
                self.assertEqual(rule['tags']['cloud'],['aws'])
                self.assertTrue(rule['tags']['service'])
                self.assertEqual(set(rule['tags']),{'cloud','service','tactic','other'})

    def test_catalog_discovery_groups(self):
        rules=[json.loads(p.read_text()) for folder in ('cloudtrail','guardduty','correlation') for p in (ROOT / folder).glob('*.json') if int(p.name[:3]) in range(1,36)]
        rds={r['rule_id'][:3] for r in rules if 'rds' in r.get('tags',{}).get('service',[])}
        leakage={r['rule_id'][:3] for r in rules if 'data-leakage' in r.get('tags',{}).get('other',[])}
        self.assertEqual(rds, {'019','031','032','033'})
        self.assertEqual(leakage, {'018','019','026','031','032','033','034','035'})
        self.assertEqual(rds & leakage,rds)
        self.assertEqual({r['rule_id'][:3] for r in rules if 'dynamodb' in r.get('tags',{}).get('service',[])},{'034','035'})
        for r in rules:
            if r['rule_id'][:3] in {'002','011','018','019','021','024','025','026','027','028'}:
                self.assertEqual(r['tags']['tactic'],[],r['rule_id'])

if __name__=='__main__':unittest.main()
