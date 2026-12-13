import os
import sys

import joblib
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import overseer_engine as engine  # noqa: E402


@pytest.fixture(scope="session")
def bundle(tmp_path_factory):
    """Train a small model on the synthetic KDD99 data, so tests need no download."""
    tmp = tmp_path_factory.mktemp("model")
    engine.KDD_PATH = str(tmp / "kdd.csv")
    engine.MODEL_PATH = str(tmp / "models.pkl")
    engine._generate_synthetic_kdd99()
    engine.train(n=4000)
    return joblib.load(engine.MODEL_PATH)


@pytest.fixture
def client(bundle):
    engine.stats.update(total_predictions=0, threats_detected=0, benign_count=0,
                        recent_alerts=[], email_log=[])
    return engine.create_app(bundle).test_client()


@pytest.fixture
def token_client(bundle):
    return engine.create_app(bundle, api_token="test-token").test_client()
