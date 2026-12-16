# Cobalt Dual-Engine Self-Hosted Media Downloader (+ MCP Server)

一個無廣告、無追蹤器的個人自架全能媒體下載工具，結合 **`yt-dlp` (1,800+ 影音站 + `curl-cffi` 瀏覽器指紋偽裝 + YouTube `bgutil` PO Token)**、**`gallery-dl` (300+ 圖集／插畫／相簿站)**、**六大社群原生免登入無浮水印引擎（Threads、Instagram、X / Twitter、TikTok / 抖音、小紅書、Bluesky）**、**內建 `CookieCloud` 瀏覽器全自動加密同步** 與 **官方 `cobalt` 容器備援引擎**，並附帶 **MCP 伺服器** 供 AI Agent（如 Hermes Agent、Claude、Cursor）直接呼叫。

---

## ✨ 功能特色

- **2,100+ 影音與圖集雙核心**：
  - **六大原生無浮水印專項引擎**：Meta Threads、Instagram (Reels / 10 圖輪播 / `/share/`)、X / Twitter (含 18+ 敏感片 / 4 圖 `?name=orig` / `t.co`)、TikTok / 抖音 (無浮水印 HD 影片 + Photo Mode 照片輪播 + 原聲 MP3)、小紅書 (無浮水印原畫影片 + 無損多圖)、Bluesky (ATProto PDS 原始無損影片與多圖)。
  - **`gallery-dl` 圖集引擎自動接手**：支援 Pixiv、Pinterest、微博 (Weibo)、ArtStation、DeviantArt、Tumblr、Reddit 多圖相簿、Imgur、Danbooru、Kemono 等 300+ 個圖文平台。
  - **YouTube 免登入機器人通行證 + Chrome TLS 指紋偽裝**：Docker 內建 `bgutil-ytdlp-pot-provider` 自動簽發 YouTube PO Token，並透過 Debian Slim + `curl-cffi` 突破 Cloudflare / `403` 反爬蟲阻擋。
- **☁️ 內建 `CookieCloud` 全自動無感同步（免手動貼 `cookies.txt`）**：相容開源瀏覽器擴充功能 `CookieCloud`（支援 `legacy` 與 `aes-128-cbc-fixed` 端對端加密及 `gzip` 壓縮），瀏覽器背景自動同步最新登入狀態至 `https://你的網域/cookiecloud`，永久解鎖 IG / Threads / X / 小紅書 / B站 18+ 年齡限制與私人追蹤貼文（亦保留手動貼入 `cookies.txt` 備用）。
- **即時串流進度與真取消鈕**：網頁顯示即時下載百分比、網速與剩餘時間，按取消會同步終止後端程序並清理暫存。
- **手機友善 PWA 介面**：支援 iPhone (Safari 加入主畫面 / iOS 捷徑) 與 Android (Chrome 安裝應用程式與系統原生分享選單)。
- **資安防護**：內建 SSRF 私有網段阻擋、128-bit 下載通道憑證、`ACCESS_TOKEN` 密碼驗證與防暴力破解、自動定期清理過期暫存檔 (`FILE_RETENTION_DAYS`)。
- **AI Agent 整合 (MCP)**：內附零依賴 `mcp-server.js` 與 `SKILL.md`，讓 AI Agent 一句話下載影片或抽取 MP3 音訊進行逐字稿摘要。

---

## 🚀 快速開始

### 1. 本機直接執行 (Windows / macOS / Linux)
確保系統已安裝 **Node.js (18+)**、**Python 3**、**FFmpeg** 與 `yt-dlp` (`pip install -U "yt-dlp[default]"`):

```bash
node server.js
# 瀏覽器開啟 http://localhost:3000
```
Windows 使用者可直接雙擊 `start-local.bat` 啟動。

### 2. Docker / Synology NAS 部署
1. 複製 `.env.example` 為 `.env` 並設定你的專屬 `ACCESS_TOKEN` 密碼。
2. 啟動雙引擎容器：
   ```bash
   docker compose up -d --build
   ```
3. 連線至 `http://localhost:13000`（若透過反向代理公開至外網，請務必設定 `ACCESS_TOKEN` 並搭配 HTTPS）。

### 3. 串接 AI Agent (MCP)
在支援 MCP 的 AI Agent 設定檔 (`config.yaml` 或 `mcp_config.json`) 加入：

```yaml
mcp_servers:
  cobalt-downloader:
    command: "node"
    args:
      - "/path/to/cobalt-downloader/mcp-server.js"
    env:
      COBALT_API_URL: "https://your-domain.example.com"
      COBALT_ACCESS_TOKEN: "your_access_token"
      COBALT_SAVE_DIR: "/path/to/downloads"
    timeout: 180
    enabled: true
```

---

## 引擎診斷與測試

MCP 的 `cobalt_download_media` 新增選用參數 `engine_mode`：

- `auto`（預設）：先使用 yt-dlp，解析失敗再嘗試官方 Cobalt。
- `yt-dlp`：僅使用本機引擎。
- `cobalt-official`：僅使用已設定的官方 Cobalt 上游。

範例工具參數：

```json
{"url":"https://example.com/public-video","engine_mode":"auto"}
```

JSON API 使用對應欄位 `engineMode`。雙引擎失敗時，`error.attempts` 保留各引擎的 `engine`、`code`、`status_code`、`message`，並附上 `error.request_id`。NDJSON 串流的錯誤事件保留既有 `type: "error"`、`message`，額外附上 `attempts` 和 `request_id`；網頁與 MCP 都會顯示這些摘要。成功結果格式維持原樣。

滿載的 429 與已取消的本機任務不會再啟動備援下載。MCP 不會將明確的 4xx API 拒絕重送到另一個 API base；網路／5xx 失敗仍保留一次有界備援。

執行回歸測試（僅用 Node.js 內建模組；測試使用隔離的受控引擎與本機 HTTP fixture，不會下載外部影片）：

```bash
node --check server.js
node --check mcp-server.js
node --test tests/*.test.cjs
```

修改後須在實際服務主機重新建置 Docker 容器；只更新 Git 分支不會更新運行中的服務。完整影片驗收應使用一般公開影片，檢查 API 結果、實際媒體下載及 ffprobe，而不是只檢查 `/api/info`。

---

## ⚖️ 免責聲明與授權 (Disclaimer & License)

- 本專案程式碼以 [MIT License](LICENSE) 開源釋出，**僅供個人學習、技術研究與備份自己擁有合法權利之媒體內容使用**。
- 請遵守各影音平台之服務條款與當地著作權法規，切勿用於下載或散佈未經授權之受版權保護內容；使用者須自行承擔使用本工具之一切法律責任。
