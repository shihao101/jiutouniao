#!/usr/bin/env python3
"""九头鸟提示词/Skills 重构完整性守卫。仓库根目录运行：python3 scripts/verify_prompt_skill_refactor.py"""
from pathlib import Path
from collections import Counter
import json, re, sys

ROOT = Path(__file__).resolve().parent.parent
BASELINE = json.loads((ROOT / 'eval/prompt_skill_refactor_baseline.json').read_text(encoding='utf-8'))
HEADS, PROMPTS, SKILLS = ROOT/'heads', ROOT/'prompts', ROOT/'skills'
expected_heads = {'main', *(f's{i}' for i in range(1,9)), 'specA','specB1','specB2','specW'}
expected_prompts = {'loop-core','loop-core-s4','loop-core-s67','loop-core-resume'}
head_files = {p.stem:p for p in HEADS.glob('*.md')}
prompt_files = {p.stem:p for p in PROMPTS.glob('*.md')}
skill_files = {p.stem:p for p in SKILLS.glob('*.md')}
manifest = json.loads((SKILLS/'manifest.json').read_text(encoding='utf-8'))
manifest_ids = {x['id'] for x in manifest.get('skills',[])}
old_skill_ids = set(BASELINE['skill_ids'])
checks=[]
def check(name, ok, detail=''):
    checks.append((name,bool(ok),detail))

check('S1-S8 八阶段文件齐全', {f's{i}' for i in range(1,9)} <= set(head_files))
check('主控与四专项文件齐全', {'main','specA','specB1','specB2','specW'} <= set(head_files))
check('头文件无意外丢失', set(head_files) == expected_heads, f'actual={sorted(head_files)}')
check('四份核心提示词齐全', set(prompt_files) == expected_prompts, f'actual={sorted(prompt_files)}')
check('八阶段均保留目标与交付要求', all('目标' in head_files[f's{i}'].read_text(encoding='utf-8') and '交付物' in head_files[f's{i}'].read_text(encoding='utf-8') for i in range(1,9)))
check('所有头 frontmatter ID 与文件名一致', all(re.search(r'^id:\s*'+re.escape(k)+r'\s*$',v.read_text(encoding='utf-8'),re.M) for k,v in head_files.items()))
check('全部旧 Skill ID 保留', old_skill_ids <= set(skill_files), f'missing={sorted(old_skill_ids-set(skill_files))}')
check('新增 Skill 仅为共同前置契约', set(skill_files)-old_skill_ids == {'mobile-test-preconditions'}, f'added={sorted(set(skill_files)-old_skill_ids)}')
check('技能文件与 manifest 一一对应', set(skill_files)==manifest_ids and len(manifest.get('skills',[]))==len(skill_files), f'files={len(skill_files)} manifest={len(manifest_ids)}')
check('manifest count 正确', manifest.get('count')==len(skill_files), f"count={manifest.get('count')} actual={len(skill_files)}")
check('版本常量、README 与更新记录一致', 'const App = \"10.1.2\"' in (ROOT/'server/internal/version/version.go').read_text(encoding='utf-8') and '当前版本 **v10.1.2**' in (ROOT/'README.md').read_text(encoding='utf-8') and "v: 'v10.1.2'" in (ROOT/'web-app/src/data/changelog.js').read_text(encoding='utf-8'))
check('README 技能数量与 manifest 一致', f'目录 {len(skill_files)} 个中文攻击剧本' in (ROOT/'README.md').read_text(encoding='utf-8'))
router=(SKILLS/'00-router.md').read_text(encoding='utf-8')
check('全部技能均可从总路由器发现', all(sid in router for sid in set(skill_files)-{'00-router'}))
rows=[x.strip() for x in router.splitlines() if x.strip().startswith('|') and not re.fullmatch(r'\|[-| :]+\|', x.strip())]
check('总路由器无完全重复表格行', not [x for x,n in Counter(rows).items() if n>1], f'duplicates={[x for x,n in Counter(rows).items() if n>1]}')
core=(PROMPTS/'loop-core.md').read_text(encoding='utf-8')
check('全局提示词包含自主红队判断', '红队自主判断' in core and '清单外攻击面' in core and '受阻不等于不存在' in core)
check('统一收口规则只保留全局单一来源', '## 阶段收口' in core and all('统一收口锚' not in p.read_text(encoding='utf-8') for p in [HEADS/f's{i}.md' for i in range(1,9)]))
mobile=(SKILLS/'mobile-test-preconditions.md').read_text(encoding='utf-8')
check('APP/小程序共同前置契约覆盖两个专项', 'specB1' in mobile and 'specB2' in mobile and 'precondition_missing' in mobile)
check('AI 专项 A1-A14 结构保留', 'A1-A14' in head_files['specA'].read_text(encoding='utf-8'))
check('APP 专项静态/动态链保留', all(x in head_files['specB1'].read_text(encoding='utf-8') for x in ('MASTG','S1-S5','D1-D8')))
check('小程序专项 W1-W10 保留', 'W1-W10' in head_files['specB2'].read_text(encoding='utf-8'))
check('Web 白盒专项 W1-W12 与 sink 语义保留', 'W1-W12' in head_files['specW'].read_text(encoding='utf-8') and 'sink' in head_files['specW'].read_text(encoding='utf-8'))
s4_head=head_files['s4'].read_text(encoding='utf-8')
check('S4 已知漏洞测试改为适用性驱动', '判断 nuclei 模板验证' in s4_head and '不得对无对应组件的目标机械运行全部工具' in s4_head)
check('S4 保留通用攻击面覆盖与清单外探索', all(x in s4_head for x in ('注入','API','业务逻辑','清单外')))
s5_head=head_files['s5'].read_text(encoding='utf-8')
check('S5 浏览器认证交由专项 Skill 且保留停止/移交', 'load_skill browser-auth' in s5_head and '连续 3 次' in s5_head and 'S5-2a' in s5_head)
s4_prompt=(PROMPTS/'loop-core-s4.md').read_text(encoding='utf-8')
check('S4/S5 深度纪律保留', all(x in s4_prompt for x in ('6 个请求','3 次测量','TDI','8 轮','depth_extend','needs_follow_up')))
check('S4/S5 OOB 与误判边界保留', all(x in s4_prompt for x in ('OOB','WAF/限速拦截','不可判定')))
meta={x['id']:x for x in manifest['skills']}
check('共同前置契约适配 B1/B2 阶段', {'specB1','specB2'} <= set(meta['mobile-test-preconditions'].get('stage_fit',[])))
# All explicit load_skill references in heads/prompts/skills must resolve.
known=set(skill_files)
load_re=re.compile(r'\bload_skill\s*\(?\s*([A-Za-z0-9_-]+)')
dangling=[]
for folder in (HEADS,PROMPTS,SKILLS):
    for p in folder.glob('*.md'):
        for sid in load_re.findall(p.read_text(encoding='utf-8')):
            if sid not in known and sid not in {'query','id','skill_id'}:
                dangling.append(f'{p.relative_to(ROOT)}->{sid}')
check('提示词与 Skills 无悬空 load_skill', not dangling, '; '.join(dangling[:20]))
# Every dependency/handoff edge must resolve.
missing_edges=[]
for sid,m in meta.items():
    for key in ('depends_on','handoff_to'):
        for target in m.get(key,[]) or []:
            if target not in known: missing_edges.append(f'{sid}.{key}->{target}')
check('manifest 依赖/交接无悬空', not missing_edges, '; '.join(missing_edges[:20]))
# Content reduction measured against the exact uploaded v10.1.1 archive.
current={'heads':sum(len(p.read_text(encoding='utf-8')) for p in HEADS.glob('*.md')),
         'prompts':sum(len(p.read_text(encoding='utf-8')) for p in PROMPTS.glob('*.md')),
         'skills':sum(len(p.read_text(encoding='utf-8')) for p in SKILLS.glob('*.md'))}
base=BASELINE['char_counts']
check('提示词总字符数下降', current['prompts'] < base['prompts'], f"{base['prompts']} -> {current['prompts']}")
check('阶段头总字符数下降', current['heads'] < base['heads'], f"{base['heads']} -> {current['heads']}")
check('Skills 总字符数下降', current['skills'] < base['skills'], f"{base['skills']} -> {current['skills']}")
check('提示词+阶段头+Skills 总字符数下降', sum(current.values()) < sum(base.values()), f"{sum(base.values())} -> {sum(current.values())}")

for name,ok,detail in checks:
    print(('PASS' if ok else 'FAIL')+'  '+name+((' — '+detail) if detail else ''))
passed=sum(1 for _,ok,_ in checks if ok)
print(f'\n结论：{passed}/{len(checks)} PASS；字符数 baseline={sum(base.values())} current={sum(current.values())} reduction={(1-sum(current.values())/sum(base.values()))*100:.2f}%')
sys.exit(0 if passed==len(checks) else 1)
