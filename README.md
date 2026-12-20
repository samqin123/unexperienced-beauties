# 人生中没有体验过的各种美好

一面慢慢收集的灵感墙：把还没体验过的美好先贴起来，等真的遇见了，再把它搬进「梦想成真」。

## 三段旅程

- **社区大厅** —— 逛预置的 24 件美好（配真实照片），按心情筛选；「随机来 6 个美好」「今天抽一张」，看中的贴到自己的小墙。
- **我的小墙** —— 贴过来的卡片都收集在这里，存在访客自己的浏览器本地，刷新不丢。
- **梦想成真** —— 真的实现了，就点「梦想成真了」，填上日期和一句话回忆，卡片搬进这里留念；也可以搬回小墙。

## 注册与个人记录保留

- **游客模式**：不用注册也能玩，个人记录（我的小墙、梦想成真、自己/AI 做的卡片）保存在浏览器本地；换设备或清缓存会丢失。
- **注册登录后**：个人记录同步到云端（腾讯云 EdgeOne 免费 KV 存储），换设备登录即可恢复；注册/登录时本地游客记录会与云端记录合并。
- 测试版为用户名 + 密码注册，无邮箱验证、暂不支持找回密码，请记好密码，且不要与重要账号共用同一密码。密码以加盐哈希存储，LLM API key 永远只存浏览器本地、不会同步到云端。

后端是 EdgeOne Edge Functions（`functions/api/`），数据存 EdgeOne KV。开通步骤：

1. 在 EdgeOne 控制台开通 KV 存储，创建一个命名空间。
2. 把命名空间绑定到本项目，**绑定变量名填 `beauties_kv`**（代码里写死了这个名字）。
3. 重新部署一次（推送代码或在 Actions 页手动运行工作流）即可生效。未绑定 KV 时网站自动降级为游客模式，不影响浏览。

## AI 做卡片（自带 key）

网站是纯静态页面，没有服务器。想用 AI 生成新卡片时，在页面里打开「LLM 配置」，选择一家模型服务商并贴入你自己的 API key 即可：

- 预置：DeepSeek、通义千问（阿里云百炼）、智谱 GLM、Moonshot Kimi、豆包（火山方舟）、MiniMax、硅基流动
- 也可以填任意 OpenAI 兼容接口（自定义 Base URL + 模型名 + key）
- 每家都有官方注册 / 获取 key 的引导链接
- **key 只保存在你自己的浏览器本地**，请求由浏览器直连你选的服务商，不经过本站任何服务器；随时可一键清除
- 没配 key 也能完整浏览、抽卡、贴墙

## 部署（EdgeOne Pages + GitHub Actions）

推送到 `main` 分支会自动部署到 EdgeOne Pages，工作流见 `.github/workflows/deploy_git_actions.yaml`。

首次部署前需要配置一次：

1. 在 [EdgeOne Pages 控制台](https://console.edgeone.ai/pages) 获取 API Token（参考官方文档《使用 GitHub Actions》：https://pages.edgeone.ai/document/use-github-actions ）。
2. 在本仓库 **Settings → Secrets and variables → Actions** 中新建仓库 Secret，名称 `EDGEONE_API_TOKEN`，值填上一步的 Token。
3. 推送代码到 `main`，或在 Actions 页手动运行 **Deploy to EdgeOne Pages** 工作流。EdgeOne 项目 `unexperienced-beauties` 不存在时会自动创建。

> Token 只放在 GitHub Secrets 里，不要写进代码或提交到仓库。

## 本地运行

直接用浏览器打开 `index.html` 即可，照片已内嵌在单个文件里，不依赖任何外部资源。

## 照片来源

卡片照片来自公开图库，每张卡片上都保留了来源署名链接。
