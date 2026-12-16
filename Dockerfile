FROM node:22-bookworm-slim

# 安裝 Python3、FFmpeg、完整版 yt-dlp (含 curl-cffi Chrome TLS 指紋偽裝)、YouTube PO Token 插件與 gallery-dl (300+ 圖集平台)
RUN apt-get update && \
    apt-get install -y --no-install-recommends python3 python3-pip ffmpeg ca-certificates && \
    pip3 install --no-cache-dir --break-system-packages -U \
      "yt-dlp[default,curl-cffi]" \
      "bgutil-ytdlp-pot-provider" \
      "gallery-dl" && \
    rm -rf /var/lib/apt/lists/*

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
  CMD node -e "fetch('http://127.0.0.1:3000/api/info').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
