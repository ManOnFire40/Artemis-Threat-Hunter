import pytest


@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path, monkeypatch):
    """Keep every test (and the subprocesses it starts, which inherit the env) away from the analyst's
    real data folder: saved hunts there would change counts, and data_dir() would create the folder."""
    monkeypatch.setenv("ARTEMIS_DATA_DIR", str(tmp_path / "artemis-data"))
