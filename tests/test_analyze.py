import json, pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "analysis"))
import analyze


class Tests(unittest.TestCase):
    def test_recorded_numbers(self):
        locked = json.loads((ROOT / "results/locked.json").read_text())
        self.assertEqual(analyze.differences(analyze.compute(), locked), [])

    def test_check_notices_a_wrong_number(self):
        self.assertTrue(analyze.differences({"a": 1.0}, {"a": 1.1}))
        self.assertTrue(analyze.differences({}, {"a": 1.0}))

    def test_no_effect_gives_p_one(self):
        pairs = [(s, 0.5, 0.5) for s in "abcdefgh"]
        self.assertEqual(analyze.test(pairs)["p"], 1.0)

    def test_all_scenarios_same_sign(self):
        pairs = [(s, 0.9, 0.9 - 0.01 * i) for i, s in enumerate("abcdefgh", 1)]
        self.assertAlmostEqual(analyze.test(pairs)["p"], 2 / 256)

    def test_gatekeeper_stops(self):
        p = dict(zip(analyze.TESTS, (0.2, 0.001, 0.001, 0.001)))
        self.assertFalse(any(reject for _, reject in analyze.decide(p).values()))


if __name__ == "__main__":
    unittest.main()
