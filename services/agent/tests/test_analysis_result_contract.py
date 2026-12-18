import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from defenseloop_agent.generated.analysis_result import AnalysisResult

EXAMPLES = Path(__file__).resolve().parents[3] / "contracts" / "examples"


@pytest.mark.parametrize("example", sorted(EXAMPLES.glob("analysis-result.*.json")), ids=lambda p: p.name)
def test_examples_match_their_expected_validity(example: Path) -> None:
    data = json.loads(example.read_text(encoding="utf-8"))

    if ".invalid." in example.name:
        with pytest.raises(ValidationError):
            AnalysisResult.model_validate(data)
    else:
        AnalysisResult.model_validate(data)
