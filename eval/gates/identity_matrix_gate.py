# -*- coding: utf-8 -*-
"""v8.9.0 离线门：灰盒身份矩阵对账（方案《九头鸟智能体深度优化改造方案》§5.1/§6.2/P2-02）。
拦截形态：①幻影身份引用——coverage.json 的 identity_ref 不在 identities.json 台账（或非
anonymous）；②身份矩阵缺口——≥2 个有效认证类身份而覆盖矩阵零身份维单元（身份差分未按
身份登记，§6.2 灰盒关键交付物=身份矩阵/接口授权矩阵/对象归属矩阵）；③七态越界——identities
kind/state 白名单外值（§5.1 身份模型口径）。identities.json 缺失 → 跳过（黑盒无身份项目/旧
数据零影响）。与引擎 identityMatrixGapIssues / record_identity 校验同口径双保险。"""
import json, os, sys

AUTHZ_KINDS = {"authenticated", "low_privilege", "high_privilege", "service"}
VALID_KINDS = {"anonymous", "authenticated", "low_privilege", "high_privilege", "service"}
VALID_STATES = {"active", "expired", "invalid", "revoked"}


def _label(ident):
    """§5.1 七态标注（kind×state→展示态，与引擎 IdentityStateLabel 同口径）。"""
    state = ident.get("state", "")
    if state != "active":
        return {"expired": "EXPIRED", "invalid": "INVALID", "revoked": "REVOKED"}.get(state, state.upper())
    kind = ident.get("kind", "")
    return {"anonymous": "ANONYMOUS", "authenticated": "AUTHENTICATED", "low_privilege": "LOW_PRIVILEGE",
            "high_privilege": "HIGH_PRIVILEGE", "service": "SERVICE_IDENTITY"}.get(kind, kind.upper())


def run(proj):
    issues = []
    ipath = os.path.join(proj, "identities.json")
    if not os.path.exists(ipath):
        return issues  # 无身份台账（黑盒项目/旧数据）→ 跳过
    try:
        with open(ipath, encoding="utf-8") as f:
            idents = json.load(f)
    except (OSError, ValueError) as e:
        return [f"[IDN] identities.json 解析失败: {e}"]
    if not isinstance(idents, list):
        idents = idents.get("identities", [])
    cpath = os.path.join(proj, "coverage.json")
    cov = []
    if os.path.exists(cpath):
        try:
            with open(cpath, encoding="utf-8") as f:
                cov = json.load(f)
        except (OSError, ValueError):
            cov = []
    if not isinstance(cov, list):
        cov = cov.get("coverage", []) if isinstance(cov, dict) else []

    # ③ 七态越界：kind/state 白名单外值（§5.1 身份模型口径漂移即台账污染）
    ids_seen = set()
    for it in idents:
        iid = it.get("id", "?")
        ids_seen.add(iid)
        if it.get("kind", "") not in VALID_KINDS:
            issues.append(f"[IDN] 身份 {it.get('name', iid)} kind={it.get('kind')} 越界——§5.1 白名单 anonymous/authenticated/low_privilege/high_privilege/service")
        if it.get("state", "") not in VALID_STATES:
            issues.append(f"[IDN] 身份 {it.get('name', iid)} state={it.get('state')} 越界——§4.3 状态机 active/expired/invalid/revoked")

    # ① 幻影身份引用：覆盖单元引用的 identity_ref 必须在台账（或 anonymous）
    for c in cov:
        ref = (c.get("identity_ref") or "").strip()
        if not ref or ref == "anonymous":
            continue
        if ref not in ids_seen:
            issues.append(f"[IDN] 覆盖单元 {c.get('endpoint', '?')} 引用幻影身份 {ref}——identity_ref 必须为台账 idn- 编号（record_identity 登记）或 anonymous")

    # ② 灰盒身份矩阵缺口：≥2 有效认证类身份而覆盖零身份维
    valid_authed = [it for it in idents if it.get("kind") in AUTHZ_KINDS and _label(it) not in ("EXPIRED", "INVALID", "REVOKED")]
    with_id = [c for c in cov if (c.get("identity_ref") or "").strip()]
    if len(valid_authed) >= 2 and not with_id:
        names = "、".join(f"{it.get('name', '?')}({_label(it)})" for it in valid_authed[:6])
        issues.append(f"[IDN] 灰盒身份矩阵缺失: {len(valid_authed)} 个有效认证类身份（{names}）而覆盖矩阵零身份维单元——"
                      f"身份差分（匿名 vs 登录、普通 vs 高权限、同角色异用户、同用户异租户）须按 update_coverage identity_ref 逐身份登记；"
                      f"确不适用时交付物声明 N/A 与原因")

    # ④ 失效身份仍在带态使用面：EXPIRED/INVALID/REVOKED 身份的凭据引用出现在新覆盖观测（引擎有效性门应拦）
    bad_refs = {it.get("credential_ref") for it in idents if _label(it) in ("EXPIRED", "INVALID", "REVOKED") and it.get("credential_ref")}
    if bad_refs:
        for c in cov:
            ref = (c.get("identity_ref") or "").strip()
            hit = next((it for it in idents if it.get("id") == ref and it.get("credential_ref") in bad_refs), None)
            if hit and c.get("status") == "vulnerable":
                issues.append(f"[IDN] 身份 {hit.get('name')}（{_label(hit)}）已失效但覆盖单元 {c.get('endpoint', '?')} 以其观测记录 vulnerable——失效身份带态观测须先 update_identity 流转并按会话失效语义重测")
    return issues


if __name__ == "__main__":
    for iss in run(sys.argv[1]):
        print(iss)
