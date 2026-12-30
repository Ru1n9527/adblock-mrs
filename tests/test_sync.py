# SPDX-License-Identifier: GPL-3.0-only
import importlib.util
import json
import os
from pathlib import Path
import unittest
import urllib.error
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('sync', Path(__file__).resolve().parents[1]/'scripts/sync.py')
sync = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sync)

def source(lines, count=None):
    if count is None:
        count = len(lines)
    return ('# Version: 2026.1\n# Number of entries: '+str(count)+'\n'+'\n'.join(lines)+'\n').encode()

class ParserTests(unittest.TestCase):
    def test_suffix_semantics(self):
        domains, _ = sync.parse_source(source(['example.com','foo.example.net']))
        self.assertEqual(sync.canonical(domains), b'+.example.com\n+.foo.example.net\n')
        self.assertEqual(sync.parse_roundtrip(sync.canonical(domains)), {'+.example.com','+.foo.example.net'})

    def test_reject_invalid_formats(self):
        for invalid in ['||example.com^','+.example.com','*.example.com','.example.com','@@||example.com^','example.com/path','http://example.com','127.0.0.1','1.2.3.4','localhost','a..com','foo.-bar.com','foo.bar-.com','Example.com',' example.com','example.com ','a_b.com','例子.com','x'*64+'.com','example.com$important','0.0.0.0 example.com','a.com\x00']:
            with self.subTest(invalid=invalid), self.assertRaises(sync.Failure):
                sync.parse_source(source([invalid]))

    def test_valid_punycode(self):
        self.assertEqual(sync.parse_source(source(['xn--bcher-kva.example']))[0], {'xn--bcher-kva.example'})

    def test_declared_count_mismatch(self):
        with self.assertRaises(sync.Failure): sync.parse_source(source(['example.com'],2))

    def test_duplicate(self):
        with self.assertRaises(sync.Failure): sync.parse_source(source(['example.com','example.com']))

    def test_empty(self):
        for data in [b'',source([]),b'<html>error</html>',b'# only comments\n']:
            with self.subTest(data=data),self.assertRaises(sync.Failure): sync.parse_source(data)

    def test_ambiguous_header(self):
        with self.assertRaises(sync.Failure): sync.parse_source(source(['example.com'])+b'# Number of entries: 1\n')

    def test_roundtrip_exact_or_suffix_loss(self):
        for data in [b'example.com\n',b'.example.com\n',b'+.example.com\n+.example.com\n',b'']:
            with self.subTest(data=data),self.assertRaises(sync.Failure): sync.parse_roundtrip(data)

    def test_full_set_mismatch_detectable(self):
        self.assertNotEqual(sync.parse_roundtrip(b'+.a.com\n'),sync.parse_roundtrip(b'+.b.com\n'))

class GuardsTests(unittest.TestCase):
    def setUp(self):
        self.policy={'absolute_min':1,'absolute_max':1000,'max_count_change_ratio':0.1,'max_churn_ratio':0.2}
        self.before={f'a{x}.example' for x in range(100)}
        self.commit='a'*40
        self.source_sha='b'*64

    def check(self, after, inputs=None, event='schedule'):
        with patch('builtins.print'):
            return sync.check_size(self.before,after,self.policy,self.source_sha,self.commit,inputs or {},event)

    def test_small_delta(self):
        d,g=self.check(self.before|{'new.example'})
        self.assertEqual(d['added'],1)
        self.assertFalse(g['large_change'])

    def test_count_large_stops(self):
        with self.assertRaises(sync.Failure): self.check(set(sorted(self.before)[:80]))

    def test_churn_same_count_stops(self):
        with self.assertRaises(sync.Failure): self.check({f'b{x}.example' for x in range(100)})

    def test_exact_manual_ack_required(self):
        after=set(sorted(self.before)[:80])
        inputs={'upstream_commit':self.commit,'reviewed_source_sha256':self.source_sha,'reviewed_delta_sha256':sync.delta_info(self.before,after)['delta_sha256'],'reviewed_count':'80','review_reason':'Reviewed complete upstream changes and confirmed expected maintenance.'}
        d,g=self.check(after,inputs,'workflow_dispatch')
        self.assertTrue(g['large_change'])
        self.assertEqual(g['manual_approval'],inputs)
        for field in inputs:
            bad=dict(inputs);bad[field]='wrong'
            with self.subTest(field=field),self.assertRaises(sync.Failure): self.check(after,bad,'workflow_dispatch')
        with self.assertRaises(sync.Failure): self.check(after,inputs,'schedule')

    def test_absolute_bounds_not_overridable(self):
        with self.assertRaises(sync.Failure): self.check(set())
        with self.assertRaises(sync.Failure): self.check({f'z{x}.example' for x in range(1001)})

    def test_delta_digest_order_independent(self):
        self.assertEqual(sync.delta_info({'a.com','b.com'},{'c.com'}),sync.delta_info(set(['b.com','a.com']),{'c.com'}))

    def test_policy_pins(self):
        root=Path(__file__).resolve().parents[1]
        policy=json.loads((root/'policy.json').read_text());lock=json.loads((root/'converter.lock.json').read_text())
        self.assertRegex(policy['bootstrap']['commit'],r'^[0-9a-f]{40}$')
        for asset in lock['assets'].values():
            self.assertRegex(asset['sha256'],r'^[0-9a-f]{64}$')
            self.assertIn('/releases/download/'+lock['version']+'/',asset['url'])

class FakeResponse:
    def __init__(self, data=b'ok', url='https://api.github.com/x'):
        self.status = 200
        self.url = url
        self._data = data

    def __enter__(self): return self

    def __exit__(self, *exc): return False

    def read(self, n=-1):
        chunk, self._data = self._data[:n], self._data[n:]
        return chunk

class FetchTests(unittest.TestCase):
    def setUp(self):
        self.requests = []
        def fake_urlopen(req, timeout=0):
            self.requests.append(req)
            return FakeResponse(url=req.full_url)
        patcher = patch.object(sync.urllib.request, 'urlopen', fake_urlopen)
        patcher.start(); self.addCleanup(patcher.stop)
        env = patch.dict(os.environ, {'GITHUB_API_TOKEN': ' dummy-token '})
        env.start(); self.addCleanup(env.stop)

    def test_token_sent_only_to_api_host(self):
        commit = 'a' * 40
        sync.fetch('https://api.github.com/repos/hagezi/dns-blocklists/commits/main')
        sync.fetch('https://raw.githubusercontent.com/hagezi/dns-blocklists/' + commit + '/LICENSE')
        sync.fetch('https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-amd64-v1-v1.19.34.gz')
        self.assertEqual(self.requests[0].get_header('Authorization'), 'Bearer dummy-token')
        self.assertEqual(self.requests[0].get_header('Accept'), 'application/vnd.github+json')
        self.assertIsNone(self.requests[1].get_header('Authorization'))
        self.assertIsNone(self.requests[2].get_header('Authorization'))

    def test_no_token_no_auth_header(self):
        with patch.dict(os.environ, {'GITHUB_API_TOKEN': ''}):
            sync.fetch('https://api.github.com/repos/Ru1n9527/adblock-mrs/git/ref/heads/dist')
        self.assertIsNone(self.requests[-1].get_header('Authorization'))

    def test_rate_limit_403_is_failure_without_token_leak(self):
        error = urllib.error.HTTPError('https://api.github.com/x', 403, 'rate limit exceeded', {'x-ratelimit-remaining': '0'}, None)
        with patch.object(sync.urllib.request, 'urlopen', side_effect=error), patch.object(sync.time, 'sleep'):
            with self.assertRaises(sync.Failure) as ctx:
                sync.fetch('https://api.github.com/repos/hagezi/dns-blocklists/commits/main')
        self.assertIn('rate limit', str(ctx.exception))
        self.assertNotIn('dummy-token', str(ctx.exception))
        self.assertNotIn('Authorization', str(ctx.exception))

    def test_404_still_propagates_for_missing_dist(self):
        error = urllib.error.HTTPError('https://api.github.com/x', 404, 'Not Found', {}, None)
        with patch.object(sync.urllib.request, 'urlopen', side_effect=error):
            with self.assertRaises(urllib.error.HTTPError):
                sync.fetch('https://api.github.com/repos/Ru1n9527/adblock-mrs/git/ref/heads/dist')

    def test_transient_503_retried_then_succeeds(self):
        error = urllib.error.HTTPError('https://api.github.com/x', 503, 'unavailable', {}, None)
        responses = [error, FakeResponse(data=b'payload', url='https://api.github.com/x')]
        def flaky(req, timeout=0):
            item = responses.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        with patch.object(sync.urllib.request, 'urlopen', side_effect=flaky), patch.object(sync.time, 'sleep') as sleep:
            self.assertEqual(sync.fetch('https://api.github.com/repos/x/y'), b'payload')
        sleep.assert_called_once()

class WorkflowTests(unittest.TestCase):
    def test_build_token_is_read_only_and_absent_from_publish(self):
        workflow = (Path(__file__).resolve().parents[1] / '.github' / 'workflows' / 'sync.yml').read_text()
        self.assertIn('permissions: {}', workflow)
        self.assertIn('contents: read', workflow)
        self.assertIn('persist-credentials: false', workflow)
        build, publish = workflow.split('  publish:', 1)
        self.assertIn('GITHUB_API_TOKEN: ${{ github.token }}', build)
        self.assertNotIn('GITHUB_API_TOKEN', publish)

if __name__=='__main__': unittest.main()
