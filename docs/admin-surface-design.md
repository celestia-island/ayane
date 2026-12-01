# ayane webui — 管理面设计宪法（2026-12-01 用户裁决）

> 本文件是本轮管理面重构的**唯一依据**；各片实现不得自行发明布局。
> 家族能力的契约以 hikari 源码 / `docs/en/design/` 为准，chest 的用法为
> 先例。冲突时：用户裁决 > 本文件 > hikari 文档 > chest 先例。

## 0. 用户裁决（原话要点）

- 页面「过于粗糙」；**很多内容应切分到不同页面**。
- 进入部分页面时**底部居中**有 hikari 按钮组切换模块（例：域名与证书页底部 =
  TLS 配置 / DNS 配置；流量统计页底部 = 入站 / 出站），各模块内容相对独立，
  **严格使用 hikari 列表能力**。
- 消除不和谐：异常边距、背景涂色的图标块、表格塞在窄卡里。
- 用户登录配置（设置页）**直接抄 shittim-chest**。

## 1. 骨架：每个管理页 = 一个页级宿主

ayane 的 `ShellLayout` 把 `RouterView` 放进 `HkAdminShell` 的 `content` 槽
（已含 `contentPadding`）。因此**每个管理页自己就是一页**，不得再在页面内叠
第二个「页级脚手架」。

```tsx
<HkScrollContainer class="ay-page" dockMode="pin">
  {{
    default: () => <PageBody />,           // 模块内容（列表 / 卡片列表 / 表格页）
    dockBottom: () => <ModuleDock />,      // 仅在「多模块页」出现
  }}
</HkScrollContainer>
```

- **一页一个 `HkAdminTablePage` 或一个 `HkCardList`**——不叠两个页头。
- 页级表格（DNS 体检、入站/出站对端）用 `HkAdminTablePage`，**全宽**；
  禁止在页面容器上写 `max-width: 860px` 一类的窄卡约束（表格要能呼吸）。
- 卡片列表（证书详情、账号、策略、工具）用 `HkCardList > HkListRow`，
  宽度可限 `max-width: 960px; margin-inline: auto`（列表不是表格）。

## 2. 底部模块切换 = `HkDockBar` + `HkPillToggleGroup`

```tsx
<HkDockBar anchor="plane" surface="glass">
  <HkPillToggleGroup
    label={t("net.modules")}
    options={[{ value: "tls", label: t("net.cert") }, { value: "dns", label: t("admin.dns") }]}
    selected={new Set([module.value])}
    onToggle={(v) => (module.value = v)}
  />
</HkDockBar>
```

- **`anchor="plane"`，不是 `bottom`**（2026-12-01 实测更正）：`bottom` 是
  `position:absolute`，在 pin 槽里包裹层测量为 0——视口不让位、dock 直接盖住
  内容尾部。`plane` 是在流锚：包裹层 = band + surface + inset，内容永不钻到
  dock 下面。chest 的 `HistoryView` 同款。
- **宿主必须是 stage**：document 模式下页面 auto 高，`dockMode="pin"` 的 dock
  只会跟在内容末尾（短页浮在页中、长页在首屏外）。`ShellLayout` 的
  `contentMode` 把三个多模块页并入 stage，`.ay-page`（`app.css`）给它们
  `height:100%` + 1.5rem 内边距——stage 自己不带内边距。
- 单选：`HkPillToggleGroup` 是多选契约，宿主始终只放一个值进 Set（流量页
  的窗口条已是这个用法）。
- 模块切换**改路由**（`/net-cert/tls` ↔ `/net-cert/dns`），刷新/深链可直达；
  侧栏高亮按前缀。
- 只在**多模块页**出现；单模块页（发件人访问控制、审计、MCP）不挂 dock。

## 3. 拆页表（路由 + 侧栏）

| 侧栏项 | 路由 | 模块（底部 dock） | 每模块的列表能力 |
|---|---|---|---|
| 设置 `/account` | `/account` | 不拆，chest 式**单页分区**（身份 / 安全 / 通行密钥花名册 / 关联登录） | `HkCardList > HkListRow`（`iconTone="muted"`），行尾 `HkRowActions` ⋯；编辑器内联展开在该行下 |
| 域名与证书 `/net-cert` | `/net-cert/tls` · `/net-cert/dns` | TLS 证书 / DNS 体检 | TLS = `HkCardList`（主体 / 签发者 / 到期 / 余期为 4 行）；DNS = `HkAdminTablePage` 全宽 |
| 流量统计 `/net-traffic` | `/net-traffic/inbound` · `/net-traffic/outbound` | 入站访问 / 出站投递 | 各一个 `HkAdminTablePage` 全宽；时间窗 pill 在页头 `actions` |
| 用户管理 `/admin` | `/admin/accounts` · `/admin/domains` · `/admin/dns` · `/admin/advanced` | 账号 / 域名 / DNS 体检 / 高级 | 账号 = 表格页；域名 = 表格页；DNS = 表格页；高级 = `HkCardList` 一行「原始状态 JSON」开关 + 编辑器 |
| 发件人访问控制 `/net-lists` | 不拆 | 无 | `HkCardList`：拒绝 / 允许两组各一列表，`HkAddTile` 添加；地址变体 = `HkCardList > HkListRow` 带 trailing `HkSwitch` |
| 审计 `/net-audit` | 不拆 | 无 | 顶部 `HkCardList`（关键词 / AI 端点 / 状态 3 行，trailing 编辑）；扫描结果 = `HkAdminTablePage` |
| MCP 工具 `/net-mcp` | 不拆 | 无 | `HkCardList > HkListRow`（每工具一行，trailing `HkSwitch`）；保存 / 轮换在页头 `actions` |

旧路由 `/net-cert`、`/net-traffic`、`/admin` → 重定向到首个模块（`/net-cert/tls` 等），
旧深链不断。

## 4. 设置页 = chest 用户配置先例

参照 `shittim-chest/packages/webui/src/components/header/SecurityFactorsModal.tsx`
的因子花名册写法：

```tsx
<HkListRow icon={KeyRound} title={t("account.password")} subtitle={t("account.passwordHint")}>
  {{ trailing: () => <HkRowActions size={28} items={[{ key: "change", label: t("account.change") }]}
                                    onSelect={() => open("password")} /> }}
</HkListRow>
{open === "password" && <div class="ay-row-editor">…HkInput ×3 + 保存…</div>}
```

- **行** = `HkListRow`（icon / title / subtitle / trailing）；**操作** = `HkRowActions`
  （`⋯` 菜单，触屏自动变具名菜单）；**不用**手搓 `.ay-security-row` + 裸 `HkIconChip`
  + 行内 ghost 按钮——那是涂色底块与边距不齐的来源。
- 编辑器内联展开在**被编辑行的正下方**（`HkCardList` 的一行里），不弹模态。
- 身份区：`HkListRow` 带 `HkAvatar` 作 leading（`icon` 槽传头像组件或用 default
  槽自绘一行），显示名 + 地址 + 管理员 tag；上传 / 移除头像走 `HkRowActions`。
- 关联登录：每个 provider 一行，trailing = 关联 / 解除（解除走 `HkConfirmDialog`）。
- 通行密钥：每把一行（名称 / 添加日期），trailing ⋯ = 重命名 / 删除；「添加」=
  列表末 `HkAddTile` 或页头 actions 的主按钮 → 内联编辑器。

## 5. 禁止清单（本轮清零）

- 页面容器 `max-width: 860px` 包裹 `HkAdminTablePage`（窄卡塞表格）。
- 同一页两个 `HkAdminTablePage` / 两个页头。
- 手搓行：`<div class="ay-*-row"><HkIconChip …/> …`（改 `HkListRow`）。
- `HkSectionCard` 上挂 `icon` 作为「标题小图标」（视觉噪音）；页级图标归
  `HkAdminTablePage` 的 `icon`（页头）或 `HkListRow` 的 `icon`（行），别处不出现。
- **`HkListRow` 的 `icon` 不显式给 `iconTone`**：默认 `primary` = 主色 12% 底，
  就是用户点名的「背景涂色图标块」。全仓管理页统一 `iconTone="muted"`
  （`muted` = 灰 12% 底、不加颜色）。
- `actions: () => <span />` 占位（NetCertView 现状）。
- 自造 CSS 命名空间承载布局（`.ay-cert-row` 等）；布局由家族组件的槽承担。

## 6. 门禁与验收

- `pnpm exec vue-tsc --noEmit`、`pnpm run build` 绿；dist 重建随 PR。
- i18n：新增键 **×9 locale 全补**（en / zh-Hans / zh-Hant / ja / ko / de / fr / es / ru），
  键集各 locale 对称（脚本核对）。
- 每个拆分页 / dock / 列表行在**活体**截图核验：无窄卡截断、dock 居中、行尾
  ⋯ 可用、边距与家族其它页一致。
