FROM node:22-alpine

# 安裝 Python3、FFmpeg 與完整版 yt-dlp (含 yt-dlp-ejs 及 curl-cffi 瀏覽器指紋模擬，強化 YouTube/IG/TikTok 成功率)
RUN apk add --no-cache python3 py3-pip ffmpeg && \
    (pip3 install --no-cache-dir --break-system-packages -U "yt-dlp[default,curl-cffi]" || \
     pip3 install --no-cache-dir --break-system-packages -U "yt-dlp[default]")

WORKDIR /app

COPY server.js /app/server.js
COPY public /app/public
COPY plugins /app/plugins

RUN mkdir -p /app/downloads /app/data && chmod -R a+rX /app

ENV PORT=3000
ENV PYTHONUTF8=1
ENV PYTHONIOENCODING=utf-8
ENV COBALT_UPSTREAM_URL=http://cobalt-api:9000/

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/api/info >/dev/null || exit 1

CMD ["node", "server.js"]
