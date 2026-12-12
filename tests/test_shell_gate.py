# -*- coding: utf-8 -*-
"""封壳闸回归：坏封壳不得闯关、包册不得预扣额度、并发不得双写。"""
import threading

import pytest


@pytest.fixture()
def seeded(tmp_path, monkeypatch):
    monkeypatch.setenv("NESTPACK_DATA", str(tmp_path))
    from seed import seed_data
    seed_data()
    return tmp_path


def _create(sniff_no, pack_code, status="展开中"):
    from services.nest_expand_service import create_item
    return create_item(
        {
            "job_no": "JOB-NEW-" + sniff_no,
            "sniff_no": sniff_no,
            "claimed_depth": 2,
            "inner_count": 2,
            "status": status,
        },
        "tester",
    )


def _count_jobs(sniff_no):
    from db import connect
    with connect() as conn:
        return conn.execute(
            "SELECT COUNT(*) AS c FROM nest_jobs WHERE sniff_no=?", (sniff_no,)
        ).fetchone()["c"]


def test_failed_sniff_rejects_expand_and_adds_no_formal_row(seeded):
    """假绿甲：外层嗅探仍挂失败红签时，正式展开主行不得涨出新单。"""
    from services import shell_gate

    before = _count_jobs("SNF-BROKEN")
    with pytest.raises(shell_gate.ExpandLocked) as exc:
        _create("SNF-BROKEN", "NPK-BROKEN")
    assert "封壳异常" in str(exc.value)
    assert _count_jobs("SNF-BROKEN") == before


def test_pack_list_does_not_reserve_quota_for_broken_shell(seeded):
    """假绿乙：包册登记不得把坏壳包算作已占额可拆。"""
    from services.pack_service import list_items

    packs = {row["pack_code"]: row for row in list_items(200)}
    broken = packs["NPK-BROKEN"]
    assert broken["expand_state"] == "嗅探拒拆"
    assert broken["expand_locked"] is True
    assert broken["quota_used"] == 0
    assert broken["quota_reserved"] == 0
    assert broken["quota_remaining"] == broken["quota_total"]


def test_concurrent_expand_on_broken_shell_cannot_double_write(seeded):
    """假绿丙：双会话同抢同一坏壳包，全部被拒，正式主行不双写。"""
    from services import shell_gate

    before = _count_jobs("SNF-BROKEN")
    results = []

    def worker():
        try:
            _create("SNF-BROKEN", "NPK-BROKEN")
            results.append("ok")
        except shell_gate.ExpandLocked:
            results.append("rejected")
        except Exception as exc:  # pragma: no cover - 诊断用
            results.append("error:" + type(exc).__name__)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("rejected") == 2
    assert _count_jobs("SNF-BROKEN") == before


def test_concurrent_expand_on_clean_respects_quota(seeded):
    """正常容器并发拆解：只有额度允许的数量落正式单，其余整笔退回。"""
    from db import connect
    from services import shell_gate

    with connect() as conn:
        conn.execute("UPDATE packs SET expand_quota=1 WHERE pack_code='NPK-CLEAN'")
        conn.commit()
        baseline = shell_gate.quota_used(conn, "NPK-CLEAN")

    outcomes = []

    def worker():
        try:
            _create("SNF-01", "NPK-CLEAN")
            outcomes.append("ok")
        except shell_gate.ExpandLocked:
            outcomes.append("rejected")

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # 种子里已有 JOB-01 / JOB-DEEP 占用额度，配额改为 1 后两路并发都必须被拒，
    # 且正式单数量不得因并发再涨，避免额度统计偏斜。
    assert outcomes.count("ok") == 0
    assert outcomes.count("rejected") == 2
    with connect() as conn:
        assert shell_gate.quota_used(conn, "NPK-CLEAN") == baseline


def test_three_pages_agree_on_one_state(seeded):
    """跨页互斥：包册、嗅探详情、展开队列对坏壳包给出同一互斥态。"""
    from services.pack_service import list_items as packs
    from services.outersniff_service import list_items as sniffs
    from services.nest_expand_service import list_items as jobs

    pack_state = {p["pack_code"]: p["expand_state"] for p in packs(200)}
    sniff_state = {s["sniff_no"]: s["expand_state"] for s in sniffs(200)}
    assert pack_state["NPK-BROKEN"] == "嗅探拒拆"
    assert sniff_state["SNF-BROKEN"] == "嗅探拒拆"

    for job in jobs(200):
        state = job["expand_state"]
        assert state in {"嗅探拒拆", "可展开", "待嗅探", "额满"}
        # 拒拆标识与正式展开标识不得并写：拒拆行不得同时挂「已展开」。
        if state == "嗅探拒拆":
            assert job["status"] != "已展开"
        if job.get("formal") == 0:
            assert state == "嗅探拒拆"


def test_shadow_job_cannot_be_promoted_to_formal(seeded):
    """影子拆解单不得充当正式记录。"""
    from db import connect
    from services.nest_expand_service import update_status

    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO nest_jobs(job_no, sniff_no, claimed_depth, inner_count, formal, status, note, actor, created_at, updated_at) "
            "VALUES ('JOB-SHADOW','SNF-01',2,2,0,'草稿','shadow','tester','','')"
        )
        shadow_id = int(cur.lastrowid)
        conn.commit()
    with pytest.raises(ValueError):
        update_status(shadow_id, "已展开", "tester")
