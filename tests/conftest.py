"""Explicit synthetic model for integration tests; no ignored local artifact needed."""
import joblib
import numpy as np
import pytest
from sklearn.linear_model import LogisticRegression


@pytest.fixture(scope="session")
def synthetic_integration_model(tmp_path_factory):
    # Fixed, in-memory synthetic four-feature model. This is a software test
    # fixture, never a classification or performance research result.
    rng = np.random.default_rng(20261130)
    x = rng.uniform(0, 1, size=(80, 4))
    y = (x[:, 2] - x[:, 3] + .2*x[:, 1] > .1).astype(int)
    model = LogisticRegression(max_iter=200).fit(x, y)
    path = tmp_path_factory.mktemp("appad-model") / "lr_model.joblib"
    joblib.dump(model, path)
    return path


@pytest.fixture(scope="module", autouse=True)
def explicit_legacy_test_model(request, synthetic_integration_model):
    # The historical tests expected a Git-ignored output_lr/lr_model.joblib.
    # Redirect only those test modules; preserve production missing-file errors.
    if request.module.__name__.split(".")[-1] in {
        "test_server_module", "test_server_app", "test_end_to_end", "test_adaptive_routing"
    }:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr("server_module.server.resolve_model_path", lambda: synthetic_integration_model)
            yield
    else:
        yield
