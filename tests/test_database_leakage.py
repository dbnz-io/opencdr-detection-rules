"""Run with OPENCdr_ENGINE_ROOT pointing at a real Core checkout; no AWS calls.
Fixtures are Python objects so recursive JSON rule loaders cannot ingest them.
"""
import copy
import json
import os
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
engine = os.environ.get('OPENCDR_ENGINE_ROOT')
if not engine:
    raise RuntimeError('Set OPENCDR_ENGINE_ROOT to the Core repository containing src/domain')
sys.path.insert(0, engine)
from src.domain.ocsf_min_parser import build_default_router
from src.domain.detection_engine import run_detection
from src.domain.rule_schema import validate_rule_document

PARAMS = {
    '031': {'attributeName': 'restore', 'valuesToAdd': ['all'], 'dBSnapshotIdentifier': 'customer-backup'},
    '032': {'attributeName': 'restore', 'valuesToAdd': ['999900001111'], 'dBClusterSnapshotIdentifier': 'customer-cluster-backup'},
    '033': {'sourceArn': 'arn:aws:rds:us-east-1:111122223333:snapshot:customer-backup', 's3BucketName': 'analytics-export', 'iamRoleArn': 'arn:aws:iam::111122223333:role/export', 'exportTaskIdentifier': 'export-1'},
    '034': {'tableArn': 'arn:aws:dynamodb:us-east-1:111122223333:table/customers', 's3Bucket': 'analytics-export', 's3BucketOwner': '999900001111', 'exportType': 'FULL_EXPORT'},
    '035': {'tableName': 'customers', 'limit': 100, 'segment': 0, 'totalSegments': 4},
}

def event(rule, params):
    service = rule['conditions'][1]['value']
    return {'version': '0', 'id': 'eb-1', 'source': 'aws.' + service.split('.')[0],
        'detail-type': 'AWS API Call via CloudTrail', 'account': '111122223333', 'region': 'us-east-1', 'time': '2026-12-02T12:00:00Z',
        'detail': {'eventVersion': '1.11', 'eventID': 'ct-1', 'eventTime': '2026-12-02T12:00:00Z', 'eventSource': service,
            'eventName': rule['conditions'][2]['value'][0], 'awsRegion': 'us-east-1', 'recipientAccountId': '111122223333',
            'userIdentity': {'type': 'AssumedRole', 'accountId': '111122223333', 'principalId': 'ROLE:session', 'arn': 'arn:aws:sts::111122223333:assumed-role/export/session'},
            'sourceIPAddress': '203.0.113.10', 'userAgent': 'aws-cli/2', 'requestParameters': copy.deepcopy(params), 'responseElements': None}}

class DatabaseRules(unittest.TestCase):
    def test_pack(self):
        for path in sorted((ROOT / 'cloudtrail').glob('03[1-5]_*.json')):
            rule = json.loads(path.read_text())
            validate_rule_document(rule)
            self.assertFalse(rule['enabled'])
            self.assertEqual(rule['response_actions'], [])
            rule['enabled'] = True  # Opt in only inside this offline test.
            raw = event(rule, PARAMS[path.name[:3]])
            def signals(raw):
                parsed = build_default_router().parse(raw)
                return run_detection(parsed, [rule]) if parsed else []
            with self.subTest(rule=rule['rule_id'], case='positive-evidence'):
                found = signals(raw)
                self.assertEqual(len(found), 1)
                signal = found[0]
                self.assertEqual(signal['rule_id'], rule['rule_id'])
                self.assertEqual(signal['rule_version'], rule['version'])
                self.assertEqual(signal['cloud_account_id'], raw['account'])
                self.assertEqual(signal['cloud_region'], raw['region'])
                self.assertEqual(signal['actor']['arn'], raw['detail']['userIdentity']['arn'])
                self.assertEqual(signal['network']['source_ip'], '203.0.113.10')
                self.assertEqual(signal['raw_event'], raw)
            variants = {}
            for label, key, value in [('failed', 'errorCode', 'AccessDenied'), ('other-api','eventName','DescribeTable'), ('wrong-service','eventSource','iam.amazonaws.com')]:
                changed = copy.deepcopy(raw); changed['detail'][key] = value; variants[label] = changed
            changed = copy.deepcopy(raw); changed['detail']['requestParameters'] = None; variants['missing-params'] = changed
            for label, changed in variants.items():
                with self.subTest(rule=rule['rule_id'], case=label): self.assertEqual(signals(changed), [])
            for required in rule['conditions'][4:]:
                if required['field'].startswith('raw_event.detail.requestParameters.'):
                    changed = copy.deepcopy(raw)
                    del changed['detail']['requestParameters'][required['field'].split('.')[-1]]
                    with self.subTest(rule=rule['rule_id'], case='missing-'+required['field']): self.assertEqual(signals(changed), [])
            if path.name[:3] in ['031', '032']:
                for api in rule['conditions'][2]['value']:
                    changed = copy.deepcopy(raw); changed['detail']['eventName'] = api
                    with self.subTest(rule=rule['rule_id'], case=api): self.assertEqual(len(signals(changed)), 1)
                for params in [{'attributeName':'restore','valuesToRemove':PARAMS[path.name[:3]]['valuesToAdd']}, {'attributeName':'other','valuesToAdd':['all']}]:
                    changed = copy.deepcopy(raw); changed['detail']['requestParameters'] = params
                    with self.subTest(rule=rule['rule_id'], case=str(params)): self.assertEqual(signals(changed), [])
            if path.name[:3] == '032':
                for recipients, expected in [(['all'],0), ([],0), (['123'],0), (['111122223333','999900001111'],1)]:
                    changed = copy.deepcopy(raw); changed['detail']['requestParameters']['valuesToAdd'] = recipients
                    with self.subTest(case=str(recipients)): self.assertEqual(len(signals(changed)),expected)
            # Retries and delayed delivery still match; domain matcher performs no dedup.
            self.assertEqual(len(signals(raw)), 1)
            changed = copy.deepcopy(raw); changed['time'] = '2026-12-02T13:00:00Z'
            self.assertEqual(len(signals(changed)),1)
            rule['enabled'] = False
            self.assertEqual(signals(raw), [])

if __name__ == '__main__': unittest.main(verbosity=2)
