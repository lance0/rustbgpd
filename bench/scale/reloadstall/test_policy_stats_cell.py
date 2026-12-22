#!/usr/bin/env python3
"""Focused checks for the policy-stats cell's audit parser and flat verdict."""
import tempfile
import unittest
from pathlib import Path

import json

from policy_stats_cell import (COMPILERS, MIN_IN_BAND_PAIRS, classify_stats_call, compiler_processes, flat_verdict,
                               in_band_problem, load_compiler_names, pair_offset, parse_summary, percentile,
                               run_verdict, validate_reply)

SUMMARY = ('stage=export elapsed_ms=597 budget_ms=1999 rpc_elapsed_ms=598 code=Ok; '
           'stage=import elapsed_ms=1402 budget_ms=1401 rpc_elapsed_ms=2000 code=DeadlineExceeded '
           'publications=812/1000 yields=1')
LEGACY = ('stage=export elapsed_ms=597 budget_ms=1999 rpc_elapsed_ms=598 code=Ok; '
          'stage=import elapsed_ms=1471 budget_ms=1401 rpc_elapsed_ms=2070 code=DeadlineExceeded '
          'admission_ms=300 collection_ms=1171 publications=812/1000 yields=31')


class ParseSummary(unittest.TestCase):
    def test_stages_and_import_capture(self):
        export, imported = parse_summary(SUMMARY)
        self.assertEqual((export['stage'], export['elapsed_ms'], export['code']), ('export', 597, 'Ok'))
        self.assertNotIn('yields', export)
        self.assertEqual(imported['code'], 'DeadlineExceeded')
        self.assertEqual((imported['publications_read'], imported['publications_selected'], imported['yields']),
                         (812, 1000, 1))
        self.assertNotIn('admission_ms', imported)

    def test_legacy_import_substages(self):
        _, imported = parse_summary(LEGACY)
        self.assertEqual((imported['admission_ms'], imported['collection_ms'], imported['publications_read'],
                          imported['publications_selected'], imported['yields']), (300, 1171, 812, 1000, 31))

    def test_pending_admission(self):
        (stage,) = parse_summary('stage=import elapsed_ms=2000 budget_ms=2000 rpc_elapsed_ms=2001 '
                                 'code=DeadlineExceeded admission=pending')
        self.assertEqual(stage['admission'], 'pending')
        self.assertNotIn('admission_ms', stage)

    def test_malformed_segment_raises(self):
        with self.assertRaises(ValueError):
            parse_summary(COMPLETE.replace('stage=datasets', 'stage=datasets garbage'))
        with self.assertRaises(ValueError):
            parse_summary(COMPLETE + '; peer=10.0.0.1')


COMPLETE = ('stage=export elapsed_ms=75 budget_ms=1999 rpc_elapsed_ms=75 code=Ok; '
            'stage=import elapsed_ms=138 budget_ms=1924 rpc_elapsed_ms=214 code=Ok '
            'publications=1000/1000 yields=0; '
            'stage=datasets elapsed_ms=38 budget_ms=1785 rpc_elapsed_ms=252 code=Ok')
FLAT = {'pass': True}


class CompleteStageSet(unittest.TestCase):
    def verdict(self, summary, result='handler_ok'):
        _, total, reason = classify_stats_call(summary, result)
        invalid = [reason] if reason else []
        return run_verdict([], invalid, FLAT), total, reason

    def test_complete_call_passes(self):
        self.assertEqual(self.verdict(COMPLETE), ('PASS', 251, None))

    def test_missing_stage_is_invalid(self):
        without_datasets = COMPLETE.rsplit(';', 1)[0]
        verdict, total, reason = self.verdict(without_datasets)
        self.assertEqual(verdict, 'INVALID')
        self.assertIsNone(total)
        self.assertIn('incomplete', reason)

    def test_malformed_segment_is_invalid(self):
        verdict, total, reason = self.verdict(COMPLETE.replace('elapsed_ms=38', 'elapsed_ms=3.8'))
        self.assertEqual(verdict, 'INVALID')
        self.assertIsNone(total)
        self.assertIn('malformed', reason)

    def test_import_without_capture_detail_is_invalid(self):
        bare = COMPLETE.replace(' publications=1000/1000 yields=0', '')
        self.assertEqual(self.verdict(bare)[0], 'INVALID')
        yields_only = COMPLETE.replace(' publications=1000/1000 yields=0', ' yields=0')
        self.assertEqual(self.verdict(yields_only)[0], 'INVALID')

    def test_legacy_complete_call_stays_valid(self):
        legacy = COMPLETE.replace(' publications=1000/1000 yields=0',
                                  ' admission_ms=0 collection_ms=138 publications=1000/1000 yields=970')
        self.assertEqual(self.verdict(legacy), ('PASS', 251, None))

    def test_deadline_miss_stops_stages_and_stays_valid(self):
        verdict, total, reason = self.verdict(SUMMARY, result='handler_deadline_exceeded')
        self.assertIsNone(reason)
        self.assertEqual(total, 597 + 1402)
        self.assertEqual(run_verdict(['R1 pair policy_stats failed'], [], FLAT), 'FAIL')

    def test_stage_after_failure_is_invalid(self):
        after = SUMMARY + '; stage=datasets elapsed_ms=0 budget_ms=0 rpc_elapsed_ms=2000 code=Ok'
        self.assertEqual(self.verdict(after, result='handler_deadline_exceeded')[0], 'INVALID')


class FlatVerdict(unittest.TestCase):
    def test_boundary(self):
        self.assertTrue(flat_verdict([250], [100, 100, 200])['pass'])   # limit 2*100+50
        self.assertFalse(flat_verdict([251], [100, 100, 200])['pass'])

    def test_missing_samples_fail(self):
        self.assertFalse(flat_verdict([], [100])['pass'])
        self.assertFalse(flat_verdict([100], [])['pass'])

    def test_percentile_nearest_rank(self):
        self.assertEqual(percentile(list(range(1, 21)), 95), 19)
        self.assertEqual(percentile([5], 50), 5)
        self.assertIsNone(percentile([], 50))


class PairTiming(unittest.TestCase):
    def test_offset_follows_observed_transition(self):
        self.assertAlmostEqual(pair_offset(0.584, 0.110), 0.474)  # the September 2026 transition
        self.assertEqual(pair_offset(0.051, 0.110), 0.0)           # shorter than the lead: fire at once
        self.assertEqual(pair_offset(None, 0.110), 0.0)            # first reload: no observation yet

    @staticmethod
    def reload(n, offset_ms, in_band):
        calls = [{'phase': 'pair', 'op': op, 'start_minus_rib_commit_ms': offset_ms, 'in_band': in_band}
                 for op in ('neighbor', 'policy_stats')]
        calls.append({'phase': 'quiescent', 'op': 'policy_stats', 'start_minus_rib_commit_ms': 20000, 'in_band': False})
        return {'reload': n, 'complete_pair_in_band': in_band, 'calls': calls}

    def test_under_bar_names_each_miss(self):
        problem = in_band_problem([self.reload(1, 449.4, False), self.reload(2, -50, True)])
        self.assertIn(f'1 complete in-band pairs, need {MIN_IN_BAND_PAIRS}', problem)
        self.assertIn('R1 neighbor +449.4, R1 policy_stats +449.4', problem)
        self.assertNotIn('R2', problem)

    def test_misses_just_outside_the_band_do_not_print_as_edges(self):
        problem = in_band_problem([self.reload(1, 0.4, False), self.reload(2, -220.4, False)])
        self.assertIn('R1 policy_stats +0.4,', problem)
        self.assertIn('R2 policy_stats -220.4', problem)

    def test_bar_met(self):
        self.assertIsNone(in_band_problem([self.reload(n, -50, True) for n in range(1, MIN_IN_BAND_PAIRS + 1)]))
        self.assertIsNotNone(in_band_problem([self.reload(n, -50, True) for n in range(1, MIN_IN_BAND_PAIRS)]))


def stats_reply(peers=2, **extra):
    chains = [{'peer_address': f'127.1.0.{i}', 'direction': d, 'eval_errors': 0, 'policy_generation': 0,
               'terms': [{'term': 'default', 'hits': 1}]} for d in ('import', 'export') for i in range(peers)]
    return json.dumps({'chains': chains, **extra}).encode()


class ValidateReply(unittest.TestCase):
    def test_reply_with_dataset_row_validates(self):
        row = {'name': 'client-0-prefixes', 'generation': 3, 'records': 400, 'last_error': None}
        shape = validate_reply('policy_stats', stats_reply(datasets=[row]), 2)
        self.assertEqual((shape['import_rows'], shape['export_rows']), (2, 2))

    def test_omitted_datasets_validates(self):
        self.assertEqual(validate_reply('policy_stats', stats_reply(), 2)['export_rows'], 2)

    def test_non_list_datasets_fails(self):
        with self.assertRaises(AssertionError):
            validate_reply('policy_stats', stats_reply(datasets={'name': 'x'}), 2)


class CompilerRoster(unittest.TestCase):
    def test_shared_list_includes_c_compiler_and_linker(self):
        self.assertIn('gcc', COMPILERS)
        self.assertIn('ld.lld', COMPILERS)

    def test_listed_c_compiler_and_linker_are_caught_and_clean_proc_is_not(self):
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary) / 'proc'
            proc.mkdir()
            for pid, name in (('101', 'gcc'), ('102', 'ld.lld'), ('103', 'cat')):
                process = proc / pid
                process.mkdir()
                (process / 'comm').write_text(name + '\n')
            self.assertEqual(set(compiler_processes(proc=proc)), {'101', '102'})
            self.assertEqual(compiler_processes(compilers=frozenset(), proc=proc), [])
            clean = Path(temporary) / 'clean-proc'
            clean.mkdir()
            self.assertEqual(compiler_processes(proc=clean), [])

    def test_clean_compiler_name_list_is_empty(self):
        with tempfile.TemporaryDirectory() as temporary:
            listed = Path(temporary) / 'listed'
            listed.write_text('gcc\nld.lld\n\n')
            clean = Path(temporary) / 'clean'
            clean.write_text('\n')
            self.assertEqual(load_compiler_names(listed), frozenset({'gcc', 'ld.lld'}))
            self.assertEqual(load_compiler_names(clean), frozenset())


if __name__ == '__main__':
    unittest.main()
