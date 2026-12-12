# -*- coding: utf-8 -*-
"""封壳闸 · 嗅探拒拆与拆包额度的唯一事实源。

外层嗅探是展开建单的唯一前置。只要嗅探结论没有到达「已嗅探」，无论
是嗅探失败、校验和损坏还是外层未闭，都属于封壳异常：展开建单整笔退回，
包册登记、外层嗅探详情与嵌套展开队列必须显示同一个互斥态「嗅探拒拆」。

拆包额度只在正式展开主行落库时才占用。坏壳包不建正式单，因此额度不得
预先扣减；影子单（formal=0）不参与额度对账，也不得充当正式记录。
"""
from __future__ import annotations

import sqlite3
from typing import Any

SNIFF_OK = "已嗅探"

# 互斥展开态：任一行在同一时刻只能落在其中一个状态里。
STATE_NEED_SNIFF = "待嗅探"
STATE_REJECTED = "嗅探拒拆"
STATE_READY = "可展开"
STATE_QUOTA = "额满"

DEFAULT_EXPAND_QUOTA = 5.0

# 这些状态一律视为封壳异常 / 尚未达到可展开。
BLOCKING_SNIFF_STATUS = {
    "草稿",
    "在册",
    "嗅探失败",
    "外层未闭",
    "展开失败",
    "失败",
    "阻塞",
    "观察中",
}


class ExpandLocked(ValueError):
    """展开建单被封壳闸整笔退回。"""


def _row_get(row: Any, key: str, default: Any = None) -> Any:
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return default


def load_sniff(conn: sqlite3.Connection, sniff_no: str) -> sqlite3.Row | None:
    key = str(sniff_no or "").strip()
    if not key:
        return None
    return conn.execute(
        "SELECT * FROM outer_sniffs WHERE sniff_no=? ORDER BY id DESC LIMIT 1", (key,)
    ).fetchone()


def latest_sniff_for_pack(conn: sqlite3.Connection, pack_code: str) -> sqlite3.Row | None:
    key = str(pack_code or "").strip()
    if not key:
        return None
    return conn.execute(
        "SELECT * FROM outer_sniffs WHERE pack_code=? ORDER BY id DESC LIMIT 1", (key,)
    ).fetchone()


def load_pack(conn: sqlite3.Connection, pack_code: str) -> sqlite3.Row | None:
    key = str(pack_code or "").strip()
    if not key:
        return None
    return conn.execute(
        "SELECT * FROM packs WHERE pack_code=? ORDER BY id DESC LIMIT 1", (key,)
    ).fetchone()


def sniff_is_ready(sniff: Any) -> bool:
    """只有「已嗅探」且闭合标记不是未闭，才允许展开。"""
    if sniff is None:
        return False
    status = str(_row_get(sniff, "status", "") or "")
    closed = str(_row_get(sniff, "closed_flag", "") or "")
    if status != SNIFF_OK:
        return False
    if closed and closed != "已闭":
        return False
    return True


def sniff_reject_reason(sniff: Any) -> str:
    if sniff is None:
        return "封壳异常：尚未嗅探外层容器，展开建单已锁"
    status = str(_row_get(sniff, "status", "") or "未知")
    closed = str(_row_get(sniff, "closed_flag", "") or "")
    detail = status
    if closed and closed != "已闭":
        detail = detail + "，闭合标记=" + closed
    return "封壳异常：外层嗅探未达已嗅探（当前：" + detail + "），展开建单已锁"


def _quota_total(conn: sqlite3.Connection, pack_code: str) -> float:
    pack = load_pack(conn, pack_code)
    if pack is not None and _row_get(pack, "expand_quota") is not None:
        try:
            return float(_row_get(pack, "expand_quota"))
        except (TypeError, ValueError):
            pass
    return DEFAULT_EXPAND_QUOTA


def quota_used(conn: sqlite3.Connection, pack_code: str) -> int:
    """正式展开主行占用额度。

    仅统计嗅探过关的正式单：坏壳包即便残留历史行也不会被算成已占额可拆，
    影子单（formal=0）同样不计入。
    """
    key = str(pack_code or "").strip()
    if not key:
        return 0
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM nest_jobs j "
            "JOIN outer_sniffs s ON s.sniff_no = j.sniff_no "
            "WHERE s.pack_code=? AND j.formal=1 AND s.status=?",
            (key, SNIFF_OK),
        ).fetchone()
    except sqlite3.Error:
        return 0
    return int(_row_get(row, "c", 0) or 0)


def _quota_view(conn: sqlite3.Connection, pack_code: str) -> dict[str, Any]:
    total = _quota_total(conn, pack_code)
    used = quota_used(conn, pack_code)
    remaining = max(total - used, 0)
    return {
        "quota_total": total,
        "quota_used": used,
        "quota_remaining": remaining,
        # 额度只在正式单落库时占用，读侧绝不预扣。
        "quota_reserved": 0,
    }


def pack_gate(conn: sqlite3.Connection, pack: Any) -> dict[str, Any]:
    """包册登记一行的展开闸视图（互斥态）。"""
    pack_code = str(_row_get(pack, "pack_code", "") or "")
    sniff = latest_sniff_for_pack(conn, pack_code)
    quota = _quota_view(conn, pack_code)
    if sniff is None:
        return {
            "expand_state": STATE_NEED_SNIFF,
            "expand_locked": True,
            "expand_reason": "尚未嗅探外层容器，展开建单已锁",
            "expand_lane": "wait",
            "sniff_no": "",
            "sniff_status": "",
            "shell_ok": False,
            **quota,
        }
    sniff_status = str(_row_get(sniff, "status", "") or "")
    if not sniff_is_ready(sniff):
        return {
            "expand_state": STATE_REJECTED,
            "expand_locked": True,
            "expand_reason": sniff_reject_reason(sniff),
            "expand_lane": "reject",
            "sniff_no": str(_row_get(sniff, "sniff_no", "") or ""),
            "sniff_status": sniff_status,
            "shell_ok": False,
            **quota,
        }
    if quota["quota_remaining"] <= 0:
        return {
            "expand_state": STATE_QUOTA,
            "expand_locked": True,
            "expand_reason": "拆包额度已用尽（" + str(quota["quota_used"]) + "/" + str(quota["quota_total"]) + "）",
            "expand_lane": "quota",
            "sniff_no": str(_row_get(sniff, "sniff_no", "") or ""),
            "sniff_status": sniff_status,
            "shell_ok": True,
            **quota,
        }
    return {
        "expand_state": STATE_READY,
        "expand_locked": False,
        "expand_reason": "外层嗅探已嗅探且已闭，可展开",
        "expand_lane": "ready",
        "sniff_no": str(_row_get(sniff, "sniff_no", "") or ""),
        "sniff_status": sniff_status,
        "shell_ok": True,
        **quota,
    }


def sniff_gate(conn: sqlite3.Connection, sniff: Any) -> dict[str, Any]:
    """外层嗅探详情一行的展开闸视图（互斥态）。"""
    if sniff is None:
        return {
            "expand_state": STATE_NEED_SNIFF,
            "expand_locked": True,
            "expand_reason": "尚未嗅探外层容器，展开建单已锁",
            "expand_lane": "wait",
            "shell_ok": False,
        }
    pack_code = str(_row_get(sniff, "pack_code", "") or "")
    quota = _quota_view(conn, pack_code)
    sniff_status = str(_row_get(sniff, "status", "") or "")
    if not sniff_is_ready(sniff):
        return {
            "expand_state": STATE_REJECTED,
            "expand_locked": True,
            "expand_reason": sniff_reject_reason(sniff),
            "expand_lane": "reject",
            "sniff_status": sniff_status,
            "shell_ok": False,
            **quota,
        }
    if quota["quota_remaining"] <= 0:
        return {
            "expand_state": STATE_QUOTA,
            "expand_locked": True,
            "expand_reason": "拆包额度已用尽（" + str(quota["quota_used"]) + "/" + str(quota["quota_total"]) + "）",
            "expand_lane": "quota",
            "sniff_status": sniff_status,
            "shell_ok": True,
            **quota,
        }
    return {
        "expand_state": STATE_READY,
        "expand_locked": False,
        "expand_reason": "外层嗅探已嗅探且已闭，可展开",
        "expand_lane": "ready",
        "sniff_status": sniff_status,
        "shell_ok": True,
        **quota,
    }


def job_gate(conn: sqlite3.Connection, job: Any) -> dict[str, Any]:
    """嵌套展开队列一行的展开闸视图（互斥态）。"""
    formal = int(_row_get(job, "formal", 1) or 0)
    sniff = load_sniff(conn, str(_row_get(job, "sniff_no", "") or ""))
    base = sniff_gate(conn, sniff)
    if not formal:
        return {
            **base,
            "expand_state": STATE_REJECTED,
            "expand_locked": True,
            "expand_reason": "影子拆解单（非正式记录），不得充当正式展开",
            "expand_lane": "shadow",
            "formal": 0,
        }
    return {**base, "formal": 1}


def gate_for_sniff_no(conn: sqlite3.Connection, sniff_no: str) -> dict[str, Any]:
    return sniff_gate(conn, load_sniff(conn, sniff_no))


def assert_can_expand(conn: sqlite3.Connection, sniff_no: str, pack_code: str = "") -> sqlite3.Row:
    """展开建单前的串行校验。

    必须在 ``BEGIN IMMEDIATE`` 事务内调用，让同一坏壳包的并发下单排队，
    先到者落库、后到者看到一致状态再被拒，不会双写展开主行。
    """
    sniff = load_sniff(conn, sniff_no)
    if sniff is None:
        raise ExpandLocked("封壳异常：找不到嗅探号 " + str(sniff_no) + "，展开建单已退回")
    if not sniff_is_ready(sniff):
        raise ExpandLocked(sniff_reject_reason(sniff))
    resolved_pack = str(pack_code or _row_get(sniff, "pack_code", "") or "")
    used = quota_used(conn, resolved_pack)
    total = _quota_total(conn, resolved_pack)
    if used >= total:
        raise ExpandLocked(
            "包册 " + resolved_pack + " 拆包额度已用尽（" + str(used) + "/" + str(total) + "），展开建单已退回"
        )
    return sniff


def summary_counts(conn: sqlite3.Connection) -> dict[str, int]:
    counts = {STATE_NEED_SNIFF: 0, STATE_REJECTED: 0, STATE_READY: 0, STATE_QUOTA: 0}
    rows = conn.execute("SELECT * FROM packs ORDER BY id DESC").fetchall()
    for pack in rows:
        state = str(pack_gate(conn, pack).get("expand_state"))
        counts[state] = counts.get(state, 0) + 1
    return counts
