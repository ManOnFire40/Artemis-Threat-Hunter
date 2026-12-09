"""Sigma repository sync: sources, archives, change detection and installing rules."""
import io
import json
import zipfile

import pytest

from artemis import sigma_sync as ss
from artemis.app import Api
from artemis.bundle import build_payload, resource_path


def rule(rid, title, extra="", tag="attack.t1059.001", image="\\\\x.exe"):
    return (f"title: {title}\nid: {rid}\nstatus: test\nlogsource:\n  category: process_creation\n  product: windows\n"
            f"detection:\n  sel:\n    Image|endswith: '{image}'\n  condition: sel\nlevel: high\ntags:\n  - {tag}\n{extra}")


A = "11111111-1111-4111-8111-111111111111"
B = "22222222-2222-4222-8222-222222222222"
C = "33333333-3333-4333-8333-333333333333"


def make_zip(files: dict, top="sigma-master") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, text in files.items():
            z.writestr(f"{top}/{path}", text)
    return buf.getvalue()


@pytest.mark.parametrize("url,kind", [
    ("https://github.com/SigmaHQ/sigma", "github"), ("https://github.com/acme/rules.git", "github"),
    ("https://gitlab.com/acme/sec/rules", "gitlab"), ("https://files.example.com/rules.zip", "zip")])
def test_normalize_source(url, kind):
    src = ss.normalize_source({"url": url, "branch": "main", "subdir": "rules/"})
    assert src["kind"] == kind and src["subdir"] == "rules" and src["id"].startswith("repo_")


@pytest.mark.parametrize("src,msg", [
    ({"url": "http://github.com/a/b"}, "https"),
    ({"url": "https://example.com/a/b"}, "github.com"),
    ({"url": "https://user:pw@github.com/a/b"}, "token"),
    ({"url": "https://github.com/a/b", "subdir": "../x"}, ".."),
    ({"url": "https://github.com/a/b", "branch": "a b"}, "branch"),
])
def test_normalize_source_refuses(src, msg):
    with pytest.raises(ss.SyncError, match=msg):
        ss.normalize_source(src)


def test_archive_request_puts_the_token_in_a_header_only():
    src = ss.normalize_source({"url": "https://github.com/acme/rules", "branch": "dev/x"})
    url, headers = ss.archive_request(src, "s3cret")
    assert url == "https://api.github.com/repos/acme/rules/zipball/dev%2Fx" and "s3cret" not in url
    assert headers["Authorization"] == "Bearer s3cret"
    assert ss.archive_request(src, "") == ("https://codeload.github.com/acme/rules/zip/refs/heads/dev/x",
                                           {"User-Agent": "Artemis-Threat-Hunter",
                                            "Accept": "application/zip, application/octet-stream, */*"})
    gl = ss.normalize_source({"url": "https://gitlab.com/acme/sec/rules"})
    url, headers = ss.archive_request(gl, "t")
    assert url.startswith("https://gitlab.com/api/v4/projects/acme%2Fsec%2Frules/repository/archive.zip")
    assert headers["PRIVATE-TOKEN"] == "t"
    assert "Authorization" not in ss.archive_request(gl, "")[1]


def test_download_refuses_http_and_maps_errors():
    with pytest.raises(ss.SyncError, match="https"):
        ss.download("http://x/y.zip", {})

    class Opener:
        def open(self, req, timeout):
            import urllib.error
            raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, None)
    with pytest.raises(ss.SyncError, match="404"):
        ss.download("https://x/y.zip", {}, opener=Opener())


def test_rules_from_zip_strips_top_folder_and_filters():
    z = make_zip({"rules/windows/a.yml": rule(A, "A"), "rules/linux/b.yml": rule(B, "B"),
                  "rules/windows/.hidden/c.yml": rule(C, "C"), "README.md": "x"})
    assert list(ss.rules_from_zip(z, "rules/windows")) == ["rules/windows/a.yml"]
    assert sorted(ss.rules_from_zip(z, "")) == ["rules/linux/b.yml", "rules/windows/a.yml"]
    with pytest.raises(ss.SyncError):
        ss.rules_from_zip(b"not a zip")


def test_index_and_diff():
    old = ss.index_rules({"a.yml": rule(A, "A"), "b.yml": rule(B, "B"), "noid.yml": "title: x\ndetection: {}\nlogsource: {}\n"})
    assert set(old) == {A, B, "path:noid.yml"}
    new = ss.index_rules({"a.yml": rule(A, "A"), "b2.yml": rule(B, "B", "description: new\n"), "c.yml": rule(C, "C"),
                          "config.yml": "title: not a rule\n"})
    d = ss.diff(old, new)
    assert [x["key"] for x in d["new"]] == [C] and [x["key"] for x in d["changed"]] == [B]
    assert d["changed"][0]["old_path"] == "b.yml" and [x["key"] for x in d["removed"]] == ["path:noid.yml"]
    assert d["unchanged"] == 1


def test_sources_and_state(tmp_path):
    assert [s["id"] for s in ss.list_sources(tmp_path)] == ["sigmahq"]
    src = ss.normalize_source({"url": "https://github.com/acme/rules", "label": "Acme rules"})
    ss.save_state(tmp_path, src, ss.index_rules({"a.yml": rule(A, "A")}))
    sources = ss.list_sources(tmp_path)
    assert [s["id"] for s in sources] == ["sigmahq", "repo_acme_rules"] and sources[1]["rule_count"] == 1
    saved = (tmp_path / ss.SYNC_DIR / "repo_acme_rules.json").read_text(encoding="utf-8")
    assert "text" not in json.loads(saved)["rules"][A]


@pytest.fixture()
def api(tmp_path, monkeypatch):
    payload, store = build_payload(resource_path("content"), None, my_dir=tmp_path)
    archive = {"zip": make_zip({"rules/windows/a.yml": rule(A, "Rule A"), "rules/windows/b.yml": rule(B, "Rule B"),
                                "rules/windows/untagged.yml": rule(C, "No tag", tag="attack.execution")})}
    seen = {}

    def fake_download(url, headers, opener=None, max_bytes=0):
        seen["url"], seen["headers"] = url, dict(headers)
        return archive["zip"]
    monkeypatch.setattr(ss, "download", fake_download)
    a = Api(store=store, data_dir=tmp_path)
    a._archive, a._seen = archive, seen
    return a


def test_repo_sync_installs_my_sigma_and_flags_changes(api, tmp_path):
    src = {"url": "https://github.com/acme/rules", "branch": "main", "subdir": "rules/windows", "label": "Acme"}
    res = api.sync_check(src, "tok")
    assert res["first"] and res["total"] == 3 and len(res["diff"]["new"]) == 3
    assert api._seen["headers"]["Authorization"] == "Bearer tok" and "tok" not in json.dumps(res)
    out = api.sync_apply("repo_acme")
    assert out["installed"] == 2 and out["skipped"][0][0] == "rules/windows/untagged.yml"
    assert "error" not in api.get_sigma(A) and "error" not in api.get_sigma(B)
    assert "tok" not in (tmp_path / "sigma-sync" / "repo_acme.json").read_text(encoding="utf-8")
    # A rule that could not be installed is not recorded as synced: the next check offers it again.
    res = api.sync_check(src)
    assert [x["key"] for x in res["diff"]["new"]] == [C] and res["diff"]["unchanged"] == 2
    # Upstream changes B, deletes A: the check flags both; apply replaces B and removes A when asked.
    api._archive["zip"] = make_zip({"rules/windows/b.yml": rule(B, "Rule B", image="\\\\y.exe")})
    res = api.sync_check(src)
    assert [x["key"] for x in res["diff"]["changed"]] == [B]
    assert {x["key"] for x in res["diff"]["removed"]} == {A}
    out = api.sync_apply("repo_acme", True)
    assert out["installed"] == 1 and out["removed"] == 1
    assert "y.exe" in json.dumps(api.get_sigma(B)) and "error" in api.get_sigma(A)


def test_sigmahq_sync_replaces_the_bundle_and_forget_restores(api, tmp_path):
    res = api.sync_check({"id": "sigmahq"})
    assert api._seen["url"] == "https://codeload.github.com/SigmaHQ/sigma/zip/refs/heads/master"
    assert res["total"] == 3
    out = api.sync_apply("sigmahq")
    assert out["installed"] == 2  # the untagged rule does not convert (no ATT&CK technique)
    assert (tmp_path / "sigma-sync" / "sigmahq_bundle.json").is_file()
    assert out["payload"]["bundle"]["rule_count"] == 2
    assert ss.list_sources(tmp_path)[0]["rule_count"] == 3
    back = api.sync_forget("sigmahq")
    assert not (tmp_path / "sigma-sync" / "sigmahq_bundle.json").exists() and "payload" in back


def test_apply_needs_a_check(api):
    assert "check" in api.sync_apply("sigmahq")["error"]


def test_local_folder_source(api, tmp_path):
    repo = tmp_path / "repo"
    (repo / "rules").mkdir(parents=True)
    (repo / "rules" / "a.yml").write_text(rule(A, "A"), encoding="utf-8")
    res = api.sync_check({"url": str(repo), "kind": "folder", "subdir": "rules"})
    assert res["source"]["kind"] == "folder" and res["total"] == 1


def test_rule_shared_by_two_repos_is_kept_while_one_still_has_it(api, tmp_path):
    one = {"url": "https://github.com/acme/rules", "subdir": "rules/windows"}
    two = {"url": "https://github.com/fork/rules", "subdir": "rules/windows"}
    api._archive["zip"] = make_zip({"rules/windows/a.yml": rule(A, "Rule A")})
    api.sync_check(one)
    api.sync_apply("repo_acme_rules")
    api.sync_check(two)
    api.sync_apply("repo_fork_rules")
    # The first repository drops A; the fork still ships it, so it stays installed.
    api._archive["zip"] = make_zip({"rules/windows/b.yml": rule(B, "Rule B")})
    api.sync_check(one)
    out = api.sync_apply("repo_acme_rules", True)
    assert out["removed"] == 0 and out["kept"] == [A] and "error" not in api.get_sigma(A)
    # Once the fork drops it too, removing it deletes it.
    api.sync_check(two)
    out = api.sync_apply("repo_fork_rules", True)
    assert out["removed"] == 1 and "error" in api.get_sigma(A)


def test_sync_never_replaces_your_own_or_edited_rules(api, tmp_path):
    from artemis.mysigma import save_sigma
    my = tmp_path / "my-sigma"
    save_sigma(my, rule(A, "My own A", image="\\\\mine.exe"), None)          # written by the analyst
    api._archive["zip"] = make_zip({"rules/windows/a.yml": rule(A, "Rule A"), "rules/windows/b.yml": rule(B, "Rule B")})
    src = {"url": "https://github.com/acme/rules", "subdir": "rules/windows"}
    api.sync_check(src)
    out = api.sync_apply("repo_acme_rules")
    assert out["installed"] == 1 and "your own rule" in out["skipped"][0][1]
    assert "mine.exe" in json.dumps(api.get_sigma(A))
    # The analyst edits the synced B; upstream then changes B: the edit is kept.
    save_sigma(my, rule(B, "Rule B", image="\\\\edited.exe"), None, rule_id=B, on_duplicate="replace")
    api._archive["zip"] = make_zip({"rules/windows/b.yml": rule(B, "Rule B", image="\\\\upstream.exe")})
    api.sync_check(src)
    out = api.sync_apply("repo_acme_rules")
    assert out["installed"] == 0 and "edited" in out["skipped"][0][1]
    assert "edited.exe" in json.dumps(api.get_sigma(B))
