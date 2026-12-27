# MKSkill

**0.7.0 正式版** · [下载 v0.7.0 固定包](https://github.com/chw4851-lab/MKSkill/releases/download/v0.7.0/MKSkill-v0.7.0.zip) · [签名与校验文件](https://github.com/chw4851-lab/MKSkill/releases/tag/v0.7.0) · [18 颗技能](skills-manifest.json)

用中文整理资料、合并文稿、接续项目，也可以在自己的电脑上建立个人工作库。

## 安装或升级

新装、15 颗旧版、0.6.2 试用版均需一次可信引导。旧版没有本次签发公钥，不能自行完成这一步。已安装正式版可直接说“打开 MK，检查更新”，然后按预演决定是否升级。

> 请按 MKSkill 官方固定版说明核对我的宿主、安装位置和来源。先向我核对独立可信的引导包摘要和公钥指纹。检查签名，预演技能和原库变化，保留手改、笔记和授权。等我明确同意再应用，重开后核版本与原稿。不代建库、不导入聊天、不启用后台。

### 1. 独立核验引导工具

请通过已确认身份的维护者或此前独立审核的副本，核准下列**两项**。同页下载的校验值只能比对文件，不能独立证明身份。没有可信对照时先停。选用固定 ZIP，勿使用 Source code 或开发分支。

```text
ZIP SHA-256          9bc1e008fcb063d23363c1f745f089a85b18408e2016c0f7549595501309e1a1
Ed25519 SHA-256      b04d8a4cede5732a7649e10e4560967b6bdf6a17f683d342e45cfb9b6fdbeb89
```

使用普通用户权限、可信 Python 3.10+ 和已安装的 cryptography 41+。脚本都用同一解释器。如果缺少依赖，在独立虚拟环境中按自己的软件安装规则安装，例如 `python -I -m pip install "cryptography>=41"`。后续打开 MK 也需让宿主使用可导入此库的解释器。

以下 PowerShell 示例从工作库、宿主配置及技能目录之外的新建空目录运行。先把上方固定包放到该目录。下载签名材料后，使用独立核准的公钥指纹检查原始公钥，独立验证索引和包。任何一步失败都应停止。

```powershell
$ErrorActionPreference = 'Stop'
$env:__COMPAT_LAYER = 'RunAsInvoker'
$pin = '9bc1e008fcb063d23363c1f745f089a85b18408e2016c0f7549595501309e1a1'
$fp = 'b04d8a4cede5732a7649e10e4560967b6bdf6a17f683d342e45cfb9b6fdbeb89'
$zip = (Resolve-Path ./MKSkill-v0.7.0.zip).Path
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $pin) { throw 'ZIP mismatch' }
$base = 'https://github.com/chw4851-lab/MKSkill/releases/download/v0.7.0'
foreach ($file in 'UPDATE.json','UPDATE.json.sig','ed25519-public.hex') {
    if (Test-Path $file) { throw 'Use an empty directory' }
    Invoke-WebRequest -UseBasicParsing "$base/$file" -OutFile $file
}
@'
from pathlib import Path
from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import sys, json
key = bytes.fromhex(Path("ed25519-public.hex").read_text("ascii"))
if sha256(key).hexdigest() != sys.argv[1]: raise SystemExit("key mismatch")
raw = Path("UPDATE.json").read_bytes()
Ed25519PublicKey.from_public_bytes(key).verify(Path("UPDATE.json.sig").read_bytes(), b"mk-release-v1\x00" + raw)
info = json.loads(raw)
if (info["version"], info["sha256"]) != ("0.7.0", sys.argv[2]): raise SystemExit("index mismatch")
'@ | python -I -B -X utf8 - $fp $pin
if ($LASTEXITCODE) { throw 'Verification failed' }
if (Test-Path ./bootstrap) { throw 'Use a new folder' }
python -I -B -X utf8 -m zipfile -e $zip ./bootstrap
if ($LASTEXITCODE) { throw 'Extraction failed' }
$tool = (Resolve-Path ./bootstrap/skills/mk/scripts/update.py).Path
$root = Join-Path $HOME '.agents/skills'
$state = Join-Path $HOME '.mkskill'
$opts = @('--root', $root, '--state', $state)
```

### 2. 核对实际安装后选择预演范围

先核实宿主实际加载的技能根目录。示例使用 Codex 全局目录。独立的 Claude Code 安装可将 `$root` 换为 `$HOME/.claude/skills`，并为它单独指定状态目录，再定义 `$opts`。有目录联接时核实真实来源，共享源只升级一次。不要改写联接、混用两份安装记录或让两个安装器同时管理同一目标。操作前备份原技能、状态目录和打算升级的工作库，暂停相关写入。

- **首次安装**。确认目标没有同名技能，直接用上面的 `$opts`，无需先建库。
- **0.6.2 试用版**。沿用原安装根和原状态目录。已有 installation.json 时不要加 --legacy。若是从固定包完整手工复制且没有安装记录，先核实原始来源后使用 `$opts += @('--legacy','0.6.2')`。
- **原有 15 颗**。核对原安装记录来自本仓库 `14483d21927986c7e593ee90ba8936a09fcf2365`。在预演前执行 `$opts += @('--legacy', '14483d2')`。完整安装会补到 18 颗，部分安装仅保留原选择。已由新版更新器接管的安装沿用原状态目录，不再加 `--legacy`。
- **同时升级原库**。仅对已核实的受管库追加 `$opts += @('--vault', '原工作库的真实绝对路径')`，多个库分别追加。只装技能就不传库路径。没有受管清单的笔记库保留原样，不要初始化覆盖。来源不清、同名目录冲突或安装器无法交接时，保留原件并停止。

默认在线检查[最新正式版](https://github.com/chw4851-lab/MKSkill/releases/latest)，核对已签名的版本和收益。在线模式若看到更新版本，请先核实对应说明。只安装上方固定版本或离线操作时，跳过 check，先执行 `$opts += @('--bundle',$zip,'--sha256',$pin)`，保持 ZIP 与两份签名元数据同目录。两种模式都校验签名。

```powershell
if ($opts -notcontains '--bundle') {
    python -I -B -X utf8 $tool check @opts
    if ($LASTEXITCODE) { throw 'Check failed' }
}
python -I -B -X utf8 $tool update @opts
```

核对 `package.root`、`selected`、`counts` 和逐库 `vaults`。如果有手改，先逐项比较。仅对已核实、上游未改的原有 Markdown，可追加 `$opts += '--keep-local'` 后重新预演，逐项核对 `kept_local`。双方都改、脚本改动、额外或缺失文件须先另存和人工处理。任何 `blocked`、命令报错或路径不符都先停下。

### 3. 确认后应用，重开核实

升级不会代开长期记录。已有授权包含工作稿时，新模板会按用途延续同一份稿件。核准这项变化和上面的范围后，在同一终端保留全部参数，输入最近一次预演的 `confirm` 值。

```powershell
$confirmation = Read-Host 'confirm'
python -I -B -X utf8 $tool update @opts --confirm $confirmation
if ($LASTEXITCODE) { throw 'Check the package and every vault before retrying' }
python -I -B -X utf8 "$root/mk/scripts/update.py" status --root $root --state $state
```

核实 `applied` 和每个库的实际结果。包可能已装好而个别库受阻，此时保留日志和备份，分别排查。要核对受管工作库，在最后一条命令加同一 `--vault` 参数。重开宿主对话，问“打开 MK，只查本机版本和当前库状态，不查更新”。本次完整安装应显示 0.7.0 或已核准的更新正式版。回到原项目核对笔记、工作稿、个人规则和修改。若只装了部分技能且没有 mk，继续用已核准的外部引导工具和安装记录。

### 以后如何查新

日常明确打开 MK，允许联网和写本地缓存时，任务结束后最多每 24 小时检查一次签名索引。只在发现新版时私下提醒，收到明确确认才安装。可说“关闭自动检查”“稍后提醒”“跳过这个版本”或“检查更新”。离线、仅只读、禁记、后台与受限场合跳过自动检查。无新版或自动查询失败均静默，手动检查可区分。没有常驻服务，纯被动使用或只打开文件夹不能保证触发。宿主不执行脚本时请手动检查。工具报错、换钥或疑似泄露时停用自动检查，独立核准新引导和新指纹后再接入。

### 需要退回时

保留原包、引导目录、状态目录和各库的备份。先处理已授权的[历史批次](skills/history-digest/references/local.md)，再决定是否[退回受管模板](skills/vault-maintain/references/init-upgrade-and-rollback.md)，最后退技能包。每一步先预演，核对后单独确认。不要删除事务或用重装覆盖新稿。

```powershell
$undo = @('--root', $root, '--state', $state)
# 仍在用的受管库逐一追加到 $undo，例如 $undo += @('--vault', '原工作库的真实绝对路径')
python -I -B -X utf8 $tool rollback @undo
```

仅在预演通过、旧包与各库兼容且确认要退回后，给上条命令追加 `--confirm` 和预演返回的 `tx_id`。回退只处理最近一笔可恢复的包事务。后续修改、缺备份或身份不符时先停下。[更新与恢复细节](skills/mk/references/update.md)

## 从一件事开始

日常照常说话，专业技能仍按场景出现。想找人帮你选方法，Claude Code 用 `/mk`，Codex 用 `$mk`，也可尝试“打开 MK”。例如“帮我把两版方案合在一起，保留今天补的验收条件”。已有工作可以接着办，无需先建库。想从今天开始也可以。

**导入历史**。指定获准读取的导出文件或目录，可以只看覆盖范围。有私人受管工作库或已明确绑定的独立笔记库、确认本人和保存范围后，才把核实过的历史决定、否决理由、假设和思考按事项写到 `经历库/历史依据.md`。进度、日志和备份留在 `.workspace/history/`。获准保存时，一条消息里的多项决定分别核对，互相矛盾的说法留下待核说明和所缺依据。已发出的关键询问可在授权下按事项去重。下次接着办相关工作，会用本人明确的新决定或更晚的已确认主档核对，证据不足且会影响眼前决策时才询问。只读时仅在当前对话判断。不会自动监听或接入日常渠道。单份临时整理不走导入。每文件上限 128 MiB，目录只查直接子文件，暂不处理 ZIP、附件和其他格式。脚本步骤和回退见[使用说明](skills/history-digest/references/local.md)。

- **Codex CLI** 已在隔离样例验证部分入口和工作稿场景，新装和升级均已重开核稿。宿主可能保留同名全局技能，需核实际路径。
- **Claude Code** 旧版已验证隔离目录下的命令发现，尚未验证登录后对话。Antigravity 的自然唤起和重载待验。
- 仅聊天或缺文件权限时，可直接贴材料，拿到可复制正文。无本地文件系统不能建库、持续存稿或升级。

**已有笔记库**。可直接说“只预演在这份旧库中使用历史消化”。先指定一份稳定的旧笔记，核对规则及库外身份文件位置。确认绑定和允许留存分开办理。不会改写已有入口、迁移笔记或启用受管升级。停用绑定即可退出，另经同意可逐批恢复，日志与备份保留。详见[独立库步骤](skills/history-digest/references/local.md#独立库)。

**合稿和送审**。按用途和读者延续同一份已授权工作稿。明确要求圆桌后，主持人核对原话、改口和必读原件，再比较各席发题版本和回件依据。替补也须收到完整同版材料。需要另外具备获准使用的独立席位、工具和访问权限。

## 可选的个人工作库

只装技能就能在单次对话中使用；如果希望 AI **跨对话记住你的决定、改口与个人思考**，请建一个独立的个人工作库：

1. **在对话里直接说**：
   > 请帮我用 `vault-maintain` 在我指定的一个全新空文件夹里建立个人工作库（例如 `我的工作库`）。
2. **确认路径与安全边界**：
   - 代理会先做只读预演并向你确认真实绝对路径；
   - **受管建库仅支持全新的干净空目录**（操作系统自动生成的 `.DS_Store`、`desktop.ini`、`Thumbs.db` 会原样保留、不拦截建库），遇到已有笔记库、代码工程目录、系统目录或宿主隐藏目录时脚本会自动拒写并保护原目录零改动（独立库历史功能见上文）。
3. **切到工作库目录开始第一件事（关键）**：
   - 建完后，请**切换到这个工作库目录开启新对话**，宿主才会自动加载其中的 `AGENTS.md`（Claude Code 同步读取 `CLAUDE.md` 入口指针）与双层规则；
   - 不需要提前填档案问卷——直接聊你眼前最想办成的一件事即可。
4. **留存授权与随时停记**：
   - 长期被动记录默认为**「未开启」**，代理首次准备长期写入前会用一句话说明范围、存放位置和关闭方式，经你同意后才开启（记录在用户完全拥有的 `工作规则/个人规则/我的工作习惯.md`）；
   - 任何时候说**“只读 / 先确认 / 不记 / 暂停记录”**都会立即停止落盘。
5. **工作稿与授权**。新版模板在授权明确覆盖稿件时，普通起草会保存完整工作稿并链接项目入口。旧模板会先询问。升级前须确认行为变化，不会改变留存开关。未决内容不作决定，确认不等于实施或外发。实际效果取决于宿主加载及执行。
6. **分清读者**。代拟给他人的消息时，整条回复只交可转发正文。想核对内部稿位置、依据和未决事项，可另说“仅供本人私阅，从项目入口核对原稿”。转发前请再核正文、链接和附件，不要共享会话记录或工具日志。
7. **旧库保留**。只更新已核基线的官方入口和通用规则。个人规则、项目、笔记及工作稿保留原位。无清单库的模板升级只能先比对，不要重建。包和库可分别回退，回退包不自动回退库。

---

管理安装请使用上面的可信引导工具。仓库根目录的旧维护脚本不用于安装和升级。

## 有哪些能力

### 一、日常自动生效

| Skill | 一句话解决什么问题 |
| :--- | :--- |
| `document-maintain` | 合并分叉稿、局部确认、竞写保护和受众拆分；单稿按工作区规则处理 |
| `verify-before-done` | **交付前真实验收**：禁止拿“提示成功 / 退出码 0”当完成，宣布改好、写好或发好前必须回读真实文件或结果 |
| `audience-gate` | **对外脱敏与受众隔离**：给客户留报价隐成本、排障群留报错码隐密钥；代拟消息按整条转发核对，内部资料只在授权范围另存或私阅 |
| `visual-check` | **视觉与页面对标自检**：生图、做网页看板、PPT 或短视频，没看高清原图 / 真视口截屏 / 抽帧严禁盲签；局部返修前锁死已满意部分 |
| `change-guard` | **轻量代码防破与减法刀**：专治 AI 把 30 行小脚本写成复杂工程、顺手改坏无关文件或弄挂正在跑的脚本 |
| `think-clarify` | **复杂问题澄清与约束补齐**：抛出模糊大问题时不甩 10 题问卷、不讲空话，先给抓手并盘点已有资源，最多补问 1–2 个决定方向的题 |
| `faithful-organize` | **保真整理与可追溯筛选**：长语音/会议整理不擅自压缩删细节；一堆候选挑重点时保留全量原编号不暗吞（明说压短或只要 1 个时自动退让） |
| `decision-track` | **重大决策定格与反纠结**：高代价/低可逆拍板时定格假设与推翻信号，带结果回来只追加不改原话；同一分叉反复打转时直接二选一收口 |
| `work-handoff` | **跨对话接续与原件交接**：换窗口保留已认可项与已否决理由不失忆；向同事、外包或子代理派活传完整原件并亲手收货验收 |
| `rule-evolve` | **纠偏止损与工作区规则生长**：执行偷换目标或遇阻停手时拉回正轨，连改两轮越改越乱时叫停止损回滚；按需沉淀工作区个人长期规矩 |

### 二、按需显式调用

| Skill | 说明 |
| :--- | :--- |
| `history-digest` | 说“把我导出的这批 AI 聊天分批读进当前私人工作库”。支持 ChatGPT conversations.json 和 Codex rollout JSONL，先预览，只处理获准来源。可从今天开始，不用接后台。归位前核对本人、授权和未决事项，历史命令不会产生执行权。 |
| `mk` | 主动入口、任务衔接、按需推荐与更新 |
| `vault-maintain` | **个人工作库维护、升级与空库初始化引导**：明确请求或 MK 联合更新按授权处理，提供只读体检、获准轻维护、干净空目录建库引导、整批安全升级与链头回退（内置零依赖脚本与官方模板） |
| `roundtable` | **多模型独立盲审圆桌**：另行配置并获准使用独立模型席位后，支持脱敏背靠背盲答与去结论证据合并重判（单模型环境直接告知无法启动） |
| `make-skill` | **造 Skill 的元技能**：把自己的高频工作方法沉淀成新 Skill，或对已有 Skill 做体检诊断与对照打磨 |

### 三、后台自动化预留（3 颗，普通对话严禁被动触发）

| Skill | 说明 |
| :--- | :--- |
| `context-digest` / `context-review` / `context-sentinel` | 面向已接入多源个人上下文采集与定时自动化的环境（时间轴统一消化、周/月向上复盘、只读主动哨兵）。注：这 3 颗需自备本地多源采集脚本，普通用户一并装入后默认休眠、零日常消耗，无需配置也无需卸载。 |

---

## 日常怎么用

- **照常提问**：直接拿手头的真事去聊（整理语音、出报价单、写小脚本、梳理卡点、审海报或页面），对应 Skill 会在需要时自动生效。
- **想主动调用时说人话就行**：比如“帮我建一个个人工作库”“体检一下我的工作库”“存一下当前进度卡”“把这份报价按客户视角拆一下”“帮我把这次合作决定记下来”。

---

## 版权与使用说明

Copyright © 2026 MKSkill (`chw4851-lab`). All rights reserved.

- **免费允许**：个人或企业在日常工作、自有业务及服务客户时免费安装、使用与本地微调；自由分享本仓库链接。
- **未经书面许可禁止**：转载搬运至其他代码仓/网盘/平台/社群、打包进其他 Skill 合集/产品/课程或作为赠品、直接售卖本仓库内容本身、公开发布修改版本、用于训练或微调人工智能模型。

完整条款见 [LICENSE](LICENSE)。
