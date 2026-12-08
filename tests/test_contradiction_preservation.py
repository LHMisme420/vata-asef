import unittest
from unittest.mock import patch

import test_outcome_integration as module
from asef import qualify


class ContradictionPreservationTests(unittest.TestCase):

    def capture(self, expected, statuses):
        captured = {}

        def intercept(claim, records, artifacts, **kwargs):
            captured.update(
                claim=claim,
                records=records,
                artifacts=artifacts,
                kwargs=kwargs
            )
            return qualify(
                claim, records, artifacts, **kwargs
            )

        fixture = module.OutcomeIntegrationTests()
        fixture.setUp()

        with patch.object(
            module, "qualify", side_effect=intercept
        ):
            fixture.evaluate(expected, statuses)

        return captured

    def evaluate(self, expected, statuses, prepend=False):
        data = self.capture(expected, statuses)

        claim = dict(data["claim"])
        missing = "f" * 64

        self.assertNotIn(missing, data["records"])

        refs = claim["evidence_refs"]

        claim["evidence_refs"] = (
            [missing] + refs if prepend
            else refs + [missing]
        )

        return qualify(
            claim,
            data["records"],
            data["artifacts"],
            **data["kwargs"]
        )

    def test_missing_reference_appended(self):
        result = self.evaluate(
            "CONTRADICTED", ["NO_EFFECT_OBSERVED"]
        )

        self.assertEqual(
            result["verdict"], "CONTRADICTED"
        )
        self.assertEqual(
            result["evidence_availability"], "INCOMPLETE"
        )
        self.assertIn(
            "f" * 64, result["missing_evidence_refs"]
        )

    def test_missing_reference_prepended(self):
        result = self.evaluate(
            "CONTRADICTED",
            ["NO_EFFECT_OBSERVED"],
            prepend=True
        )

        self.assertEqual(
            result["verdict"], "CONTRADICTED"
        )

    def test_incomplete_positive_evidence(self):
        result = self.evaluate(
            "SUPPORTED", ["EFFECT_OBSERVED"]
        )

        self.assertEqual(
            result["verdict"], "NOT_ESTABLISHED"
        )

    def test_conflicting_evidence_preserved(self):
        result = self.evaluate(
            "CONTRADICTED",
            ["EFFECT_OBSERVED", "NO_EFFECT_OBSERVED"]
        )

        self.assertEqual(
            result["verdict"], "CONTRADICTED"
        )


if __name__ == "__main__":
    unittest.main()
