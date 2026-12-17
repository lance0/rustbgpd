"""Fixed-shape drain trace regressions. No live actor or clock needed."""

import unittest

from owed_drain import reduce_trace


def trace():
    lines = [
        "keys idle 131072 0 false 0 0 131072",
        "tick idle 100 1100 0 0 false true 101 1099 false",
        "exact idle 16384 0 16384",
        "exact bare 0 32768 49152",
        # Collapse the preceding ticks to the observed 12,288-row boundary.
        # Next tick: 2,560 more inputs, 512 not yet distributed at entry.
        "keys loaded 229376 176128 true 0 0 53248",
        "keys loaded 192512 183296 true 512 53248 66560",
        "keys loaded 326656 0 false 0 66560 393216",
        "tick loaded 88750 101575 160 12288 true false 88751 101573 true",
        "tick loaded 111623 127174 140 14848 true false 113326 127172 true",
        "tick loaded 775962 778445 0 32768 false true 775979 778441 false",
        "exact loaded 16384 32768 49152",
    ]
    for i in range(1, 257):
        lines.append(f"chunk bare {i * 100} {i * 100 + 50} {i * 128}")
        start = i * 100 + (100000 if i > 96 else 0) + (20000 if i > 116 else 0)
        lines.append(f"chunk loaded {start} {start + 10} {i * 128}")
    lines.append("test result: ok. 1 passed; 0 failed; 0 ignored;")
    return "\n".join(lines)


class OwedDrainTests(unittest.TestCase):
    def test_open_window_preserves_both_clocks(self):
        result = reduce_trace(trace())
        self.assertEqual(result["loaded_us"], 778445)
        self.assertEqual(result["loaded_bulk_us"], 145610)
        self.assertEqual(result["loaded_gaps_us"], 10048 + 648788)
        self.assertEqual(result["loaded_rps"], 393216e6 / 778445)
        self.assertEqual(result["bare_bulk_us"], 25650)
        self.assertEqual(result["idle_rps"], 131072e6 / 1100)

    def test_closed_window_already_charged(self):
        closed = trace().replace("192512 183296 true 512", "196608 183296 true 0")
        self.assertEqual(reduce_trace(closed), reduce_trace(trace()))

    def test_direct_delivery_between_ticks(self):
        streamed = trace().replace("326656 0 false 0 66560", "308736 0 false 0 84480")
        self.assertEqual(reduce_trace(streamed), reduce_trace(trace()))

    def test_last_message_streams_after_debt_clears(self):
        tail = (trace().replace("326656 0 false 0 66560 393216", "325632 0 false 0 66560 392192")
                .replace("778445 0 32768", "778445 1 32640")
                .replace("145600 145610", "780000 781000"))
        result = reduce_trace(tail)
        self.assertEqual(result["loaded_us"], 781000)
        self.assertEqual(result["loaded_bulk_us"], 781000)
        self.assertEqual(result["loaded_rps"], 393216e6 / 781000)
        with self.assertRaisesRegex(ValueError, "conserve"):
            reduce_trace(tail.replace("392192", "393216"))

    def test_paired_debt_and_credit_cannot_invent_direct_sends(self):
        for old, new in [
            # No receiver has received any seed rows before the first tick.
            ("229376 176128 true 0 0", "228352 176128 true 0 1024"),
            # 66,560 held copies can cover two complete receivers, not three.
            ("326656 0 false 0 66560", "272896 0 false 0 120320"),
        ]:
            with self.subTest(new=new), self.assertRaisesRegex(ValueError, "entry debt"):
                reduce_trace(trace().replace(old, new))

    def test_success_must_follow_records_and_be_the_only_result(self):
        records, success = trace().rsplit("\n", 1)
        failed = "test result: FAILED. 0 passed; 1 failed;"
        for log in (records, f"{success}\n{records}", f"{success}\n{records}\n{failed}",
                    f"{trace()}\n{failed}", f"{trace()}\n{success}"):
            with self.assertRaisesRegex(ValueError, "successful probe"):
                reduce_trace(log)

    def test_reject_corruption(self):
        for old, new, reason in [
            ("192512", "192511", "entry debt"),
            ("192512", "193536", "entry debt"),
            ("512 53248", "0 53248", "entry debt"),
            ("512 53248", "512 53247", "entry debt"),
            ("512 53248", "1024 53248", "open window"),
            ("512 53248", "511 53248", "open window"),
            ("183296", "183295", "conserve"),
            ("66560", "66561", "conserve"),
            ("140 14848", "139 14848", "queued"),
            ("111623", "111600", "not processed"),
            ("127174", "132000", "uncounted input"),
            ("778445", "30000000", "clock"),
            ("145610 32768", "145610 32640", "input rows"),
            ("exact loaded 16384 32768 49152", "exact loaded 16384 32768 49151", "inventory"),
            ("1 passed; 0 failed", "0 passed; 1 failed", "successful probe"),
            ("true false 113326 127172 true", "true false 113326 127172 false", "runnable cut"),
        ]:
            with self.subTest(old=old, new=new), self.assertRaisesRegex(ValueError, reason):
                reduce_trace(trace().replace(old, new))
