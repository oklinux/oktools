# othertools wiki

本目录是飞书知识空间「oklinux 运维知识库」中 othertools 这些工具的文档镜像。目录下每个工具一份，和根目录的成品脚本、`src/` 下的源码对应着看。**内容以飞书原文为准**，本地文件由脚本同步生成，不要手改。

| 文件 | 飞书原文 | 对应工具 |
| --- | --- | --- |
| `okrp-开发与运维经验.md` | https://my.feishu.cn/docx/KyKcdt08PoqsZwx7Mc7c137Onnd | `src/okrp/` 隧道与反向代理 |
| `okwebview-开发与运维经验.md` | https://my.feishu.cn/docx/IxCXdgeUxopWZtxaI66c5YNpnsd | `okwebview` SSH 下看网页 |
| `opengnb-1.5-部署与运维.md` | https://my.feishu.cn/docx/JoGjdAmneofWp0xurZlcwkV3nMf | `okgnb` GNB 组网 |
| `okwebip-开发与运维经验.md` | https://my.feishu.cn/docx/CJkad5a5xoXjt0xhHMbcIFbynHh | `okwebip.py` 客户机 IP 记录服务 |

目录划分（成品留在根目录、`src/` 只放多文件源码）的约定不在本目录，见 `../../wiki/mousekey-开发与运维经验.md` 的「othertools 目录划分」一节。

## 同步

```sh
lark-cli docs +fetch --doc <文档 token> \
  --as user --doc-format markdown --scope full
```

把返回 JSON 里 `data.document.content` 落到对应 `.md`，首部补上原文链接与同步日期。
