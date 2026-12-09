# 拾遗 · AdGuard-Home-GoGoGo 双模净化规则分支 (`rules`)

本分支由 `.github/workflows/sync-shiyi-rules.yml` 每日自动从上游 [liuzq2002/shiyi](https://github.com/liuzq2002/shiyi) 同步并执行双模净化生成：

- `shiyi-gogogo-block.txt`（拦截规则，ID `1796697949`）：自动剔除 Google/GMS 更新、小米查找手机、OPPO 账号/小布助手、百度地图、开源中国及 `||ad.*^` 危险通配符误杀，并融合 GoGoGo 海外隐私追踪器与京东加强拦截规则；
- `shiyi-gogogo-allow.txt`（放行规则，ID `1796697950`）：融合上游国内 App 防误杀放行与 GoGoGo 海外银行、政务、高校、支付、Google/Apple 核心与局域网白名单。
