import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from export_catalog import build_catalog, REPOSITORY

class CatalogExport(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.git('init', '-q')
        self.git('remote', 'add', 'origin', REPOSITORY + '.git')
        (self.root / 'cloudtrail').mkdir()
        self.document = {'rule_id': 'sensitive_read', 'rule_kind': 'signal', 'version': 7, 'enabled': True,
            'notify': True, 'response_actions': [{'module': 'disable_user', 'target': {'user_name': 'actor.user_name'}}],
            'conditions': [{'field':'raw_event.detail.requestParameters.tableName','op':'matches','value':'^sensitive-'},
                           {'field':'api.error_code','op':'not_exists'}],
            'tags': {'cloud':['aws'], 'other':['Data leakage']}}
        self.file = self.root / 'cloudtrail' / '001_sensitive_read.json'
        self.file.write_text(json.dumps(self.document, indent=2) + '\n')

    def tearDown(self): self.temp.cleanup()

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), '-c', 'commit.gpgsign=false', '-c', 'user.name=Catalog fixture', '-c', 'user.email=catalog@example.invalid', *args], stderr=subprocess.PIPE).decode().strip()

    def commit(self):
        self.git('add', '.')
        self.git('commit', '-qm', 'fixture')
        return self.git('rev-parse', 'HEAD')

    def test_raw_document_and_provenance_are_lossless_and_dirty_worktree_is_ignored(self):
        raw = self.file.read_bytes(); commit = self.commit()
        self.file.write_text('{}')
        catalog = build_catalog(self.root, commit)
        entry = catalog['entries'][0]
        self.assertEqual(entry['document'], self.document)
        self.assertEqual(entry['upstream_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(catalog['commit'], commit)
        self.assertEqual(catalog, build_catalog(self.root, commit))
        digest = catalog.pop('catalog_sha256')
        self.assertEqual(digest, hashlib.sha256(json.dumps(catalog, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest())

    def test_root_stubs_excluded_and_dependencies_are_explicit(self):
        (self.root / 'test_detection_rule.json').write_text('{}')
        (self.root / 'correlation').mkdir()
        (self.root / 'correlation' / 'c.json').write_text(json.dumps({'rule_id':'c','rule_kind':'correlation','signal_conditions':[
            {'field':'rule_id','op':'in','value':['sensitive_read']}, {'field':'actor.arn','op':'not_in_list','list_id':'approved'}]}))
        (self.root / 'lists').mkdir()
        (self.root / 'lists' / 'approved.json').write_text(json.dumps({'list_id':'approved','matcher':'exact','values':['alice']}))
        catalog=build_catalog(self.root,self.commit())
        self.assertEqual(len(catalog['entries']),3)
        corr=next(e for e in catalog['entries'] if e['kind']=='correlation')
        self.assertEqual(corr['dependency_review']['references'],[{'kind':'list','runtime_id':'approved'},{'kind':'signal','runtime_id':'sensitive_read'}])
        self.assertEqual(corr['dependency_review']['dynamic_signal_selection'],[])

    def test_dynamic_correlation_is_not_assigned_guessed_dependencies(self):
        self.document.update(rule_kind='correlation',signal_conditions=[{'field':'category','op':'equals','value':'iam'}])
        self.file.write_text(json.dumps(self.document))
        review=build_catalog(self.root,self.commit())['entries'][0]['dependency_review']
        self.assertEqual(review['references'],[])
        self.assertEqual(review['dynamic_signal_selection'],self.document['signal_conditions'])

    def test_unpinned_refs_and_wrong_repository_rejected(self):
        commit=self.commit()
        for ref in ['main',commit.upper(),commit[:12],'../main']:
            with self.subTest(ref=ref),self.assertRaises(ValueError):build_catalog(self.root,ref)
        self.git('remote','set-url','origin','https://example.invalid/other')
        with self.assertRaisesRegex(ValueError,'approved'):build_catalog(self.root,commit)

    def test_symlink_json_rejected(self):
        (self.root/'cloudtrail'/'unsafe.json').symlink_to('../README.md')
        with self.assertRaisesRegex(ValueError,'Unsafe'):build_catalog(self.root,self.commit())

    def test_duplicate_ids_and_duplicate_json_keys_rejected(self):
        (self.root/'cloudtrail'/'copy.json').write_bytes(self.file.read_bytes())
        with self.assertRaisesRegex(ValueError,'Duplicate catalog'):build_catalog(self.root,self.commit())
        (self.root/'cloudtrail'/'copy.json').unlink()
        self.file.write_text('{"rule_id":"one","rule_id":"two","rule_kind":"signal"}')
        with self.assertRaisesRegex(ValueError,'Duplicate JSON'):build_catalog(self.root,self.commit())

    def test_oversized_json_rejected(self):
        self.file.write_text(' ' * 65537)
        with self.assertRaisesRegex(ValueError,'exceeds'):build_catalog(self.root,self.commit())

if __name__=='__main__':unittest.main()
