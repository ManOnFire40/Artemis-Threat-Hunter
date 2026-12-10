"""YARA Forge sync: check (download + diff), install as the data folder's bundle, forget, My YARA untouched."""
import io
import json
import zipfile

import pytest

from artemis import yara_sync as ys
from artemis.app import Api, resource_path
from artemis.bundle import build_payload
from artemis.myhunts import save_yara

R1 = 'rule Forge_One { meta: description = "wmic remote" strings: $a = "wmic /node" $b = "process call create" condition: all of them }'
R2 = 'rule Forge_Two { strings: $a = "mimikatz" $b = "sekurlsa" condition: any of them }'
R2_NEW = 'rule Forge_Two { strings: $a = "mimikatz" $b = "sekurlsa::logonpasswords" condition: any of them }'
R3 = 'rule Forge_Three { strings: $a = "certutil -urlcache" $b = "-split" condition: all of them }'
MINE = 'rule Mine_Rule { strings: $a = "my-marker" $b = "my-other" condition: all of them }'


def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


@pytest.fixture()
def api(tmp_path, monkeypatch):
    payload, store = build_payload(resource_path("content"), None, my_dir=tmp_path)
    archive = {"zip": make_zip({"packages/core/yara-rules-core.yar": R1 + "\n" + R2, "README.md": "x"})}
    seen = {}

    def fake_download(url, headers, opener=None, max_bytes=0):
        seen["url"] = url
        return archive["zip"]
    monkeypatch.setattr(ys, "download", fake_download)
    a = Api(store=store, data_dir=tmp_path)
    a._archive, a._seen = archive, seen
    return a


def test_check_apply_then_diff_and_forget(api, tmp_path):
    save_yara(tmp_path / "my-yara", "T1047", MINE)
    res = api.yara_sync_check("core")
    assert api._seen["url"] == "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
    assert res["first"] and res["total"] == 2 and len(res["diff"]["new"]) == 2
    assert not (tmp_path / "yara-sync").exists()          # a check writes nothing
    out = api.yara_sync_apply()
    assert out["installed"] == 2 and "payload" in out
    assert out["payload"]["yara_bundle"]["rule_count"] == 2
    names = {r["name"] for r in api.list_rules("yara", "", None, "name", 0, 500)["items"]}
    assert {"Forge_One", "Forge_Two", "Mine_Rule"} <= names
    info = api.yara_sync_info()
    assert info["package"] == "core" and info["rule_count"] == 2 and info["synced"]
    # The next release: one rule changed, one added, one removed.
    api._archive["zip"] = make_zip({"yara-rules-core.yar": R2_NEW + "\n" + R3})
    res = api.yara_sync_check("core")
    d = res["diff"]
    assert not res["first"]
    assert [x["key"] for x in d["new"]] == ["Forge_Three"] and [x["key"] for x in d["changed"]] == ["Forge_Two"]
    assert [x["key"] for x in d["removed"]] == ["Forge_One"]
    api.yara_sync_apply()
    out = api.yara_sync_forget()
    assert not (tmp_path / "yara-sync").exists() and "payload" in out
    names = {r["name"] for r in api.list_rules("yara", "", None, "name", 0, 500)["items"]}
    assert "Forge_Three" not in names and "Mine_Rule" in names   # My YARA is never touched


def test_refusals(api, tmp_path):
    assert "error" in api.yara_sync_apply()                      # nothing checked yet
    assert "unknown package" in api.yara_sync_check("everything")["error"]
    api._archive["zip"] = b"not a zip"
    assert "not a zip" in api.yara_sync_check("core")["error"]
    api._archive["zip"] = make_zip({"../evil.yar": R1, "notes.txt": "x"})
    assert "no YARA rule file" in api.yara_sync_check("core")["error"]


def test_bundled_state_compares_with_the_built_in_rules(tmp_path):
    from artemis.yara import build_yara_bundle
    f = tmp_path / "a.yar"
    f.write_text(R1 + "\n" + R2, encoding="utf-8")
    b = build_yara_bundle([f], resource_path("content") / "yara_attack_map.yaml", None, None)
    (tmp_path / "b.json").write_text(json.dumps(b), encoding="utf-8")
    prev = ys.bundled_state(tmp_path / "b.json")
    cur = ys.index_rules({"x.yar": R1 + "\n" + R2_NEW})
    from artemis.sigma_sync import diff
    d = diff(prev, cur)
    assert d["unchanged"] == 1 and [x["key"] for x in d["changed"]] == ["Forge_Two"]


def test_download_is_https_only():
    with pytest.raises(ys.SyncError, match="https"):
        from artemis.sigma_sync import download
        download("http://github.com/x.zip", {})
