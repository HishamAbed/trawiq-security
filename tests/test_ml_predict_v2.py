import unittest
import numpy as np
import pandas as pd
from ml_models.predict import prepare_features, calculate_scores


class TestPredictV2(unittest.TestCase):
    def test_feature_order_and_extra_columns(self):
        frame = pd.DataFrame({"extra": [7], "b": [2], "a": [1]})
        result = prepare_features(frame, ["a", "b"])
        self.assertEqual(list(result.columns), ["a", "b"])
        self.assertEqual(result.iloc[0].tolist(), [1, 2])

    def test_nan_inf_and_non_numeric_cleaned(self):
        frame = pd.DataFrame({"a": [np.nan, np.inf, "bad"], "b": [-np.inf, 2, 3]})
        result = prepare_features(frame, ["a", "b"])
        self.assertTrue(np.isfinite(result.to_numpy()).all())
        self.assertEqual(result.iloc[0].tolist(), [0.0, 0.0])

    def test_missing_feature_raises(self):
        with self.assertRaises(ValueError):
            prepare_features(pd.DataFrame({"a": [1]}), ["a", "missing"])

    def test_binary_decision_scores_are_supported(self):
        top, margin = calculate_scores(FakeBinary(), np.array([[1], [2], [3]]))
        np.testing.assert_array_equal(top, [0.25, 1.5, 2.0])
        np.testing.assert_array_equal(margin, [0.25, 1.5, 2.0])

    def test_multiclass_decision_scores(self):
        top, margin = calculate_scores(FakeMulti(), np.array([[1], [2]]))
        np.testing.assert_array_equal(top, [0.9, 0.8])
        np.testing.assert_allclose(margin, [0.7, 0.3])


class FakeBinary:
    def decision_function(self, x):
        return np.array([-0.25, 1.5, -2.0])


class FakeMulti:
    def decision_function(self, x):
        return np.array([[0.2, 0.9, 0.1], [0.5, 0.8, 0.4]])


if __name__ == "__main__":
    unittest.main()
