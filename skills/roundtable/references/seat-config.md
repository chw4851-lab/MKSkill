# 席位与模型配置分离约定

本 Skill 严禁写死具体模型名、服务商或个人账号；席位模型完全由用户在本机单独维护，换机器、换订阅或升级模型代次时只改本机配置文件，不改 Skill。

## 一、配置文件定位顺序

运行时按以下顺序解析本机席位配置：
1. 环境变量 `ROUNDTABLE_CONFIG` 指定的 JSON 文件路径；
2. 宿主默认本机路由文件（例如 `~/.orca/model-routing.json` 中的 `roundtable_seats`、`roundtable_auditor` 与 `worker_slots`）；
3. 用户独立配置文件 `~/.roundtable/seats.json`。

## 二、配置文件结构约定

标准 JSON 结构示例（以下仅为字段格式，**占位符须替换为用户本机实际可用模型**）：

```json
{
  "schema_version": 1,
  "roundtable_seats": {
    "<seat_key_1>": {
      "name": "<展示名>",
      "adapter": "<可选：绑定底层隔离适配器标识，缺省按席位键名匹配>",
      "provider": "<可选：指定服务商标识>",
      "model": "<本机实际可用模型 ID>",
      "efforts": ["low", "high"],
      "enabled": true
    },
    "<seat_key_2>": {
      "name": "<展示名>",
      "adapter": "<可选>",
      "model": "<本机实际可用模型 ID>",
      "efforts": ["low", "medium", "high"],
      "enabled": true
    },
    "<optional_seat_3>": {
      "name": "<扩展备用席，平时关闭，可单轮 --seats 临时启用>",
      "adapter": "<可选>",
      "model": "<本机实际可用模型 ID>",
      "efforts": ["low", "medium", "high"],
      "enabled": false
    }
  },
  "roundtable_auditor": {
    "seat": "<可选：指定独立需求复核所用的席位键>",
    "model": "<可选：留空则沿用该席位当前模型>",
    "effort": "high"
  }
}
```

配置规则：
- `efforts` 必须按从低到高排列（子集取自 `low / medium / high / xhigh / max / ultra`），首项为 `low`；某席不支持请求档位时自动向下取不超过请求档位的最高档，并在结果中如实说明。
- `enabled` 缺省为 `true`；设为 `false` 的备用席平时不自动参会，仅当用户在对话中点名临时加入（如 `--seats`）时启用，不改动本机默认配置。
- 隔离席位适配器规范：每次 L1/L2 无工具盲答必须在临时虚拟沙箱内自建独立运行主目录，仅接入最小登录凭据、不继承用户真实全局规则文件（`AGENTS.md`、`config.toml`、`hooks.json`、全局 Skills 等），确保用户正常安装插件或修改本机全局配置不影响圆桌出席，且任务结束立即销毁临时目录。
- L3 多 Worker 编排优先复用本机配置中各席位对应的 Agent/模型，且先用宿主命令核对当前真实可用模型列表，绝不继续派发已下线旧代次或不可用槽位。

## 三、首次安装 / 无本机配置时的引导流程

当新机器或陌生用户首次触发本 Skill、且未找到有效席位配置时：
1. 先只读探测当前宿主与本机已登录可用的模型/CLI 列表。
2. 向用户列出检测到的可用模型家族，请用户一次确认：
   - 启用哪 2–4 个不同家族的模型作为默认圆桌席位；
   - 默认思考档位与配置文件保存路径（默认 `~/.roundtable/seats.json`）。
3. 获确认后写入本机配置文件（严禁将任何凭据、API Key、Token 写入配置文件或 Skill 目录），再继续执行本次圆桌；此后所有 L1/L2 运行均自动沿用，不再重复询问（运行时确认纪律以 `SKILL.md` 第二节为唯一真源）。
