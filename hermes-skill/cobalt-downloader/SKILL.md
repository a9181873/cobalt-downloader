---
name: cobalt-downloader
description: Download videos, MP3 audio, GIFs, and multi-image galleries from YouTube, Threads, Instagram, X (Twitter), TikTok/Douyin (watermark-free), Xiaohongshu/RedNote (watermark-free), Bluesky, Pixiv, Pinterest, Weibo, Bilibili, Facebook, and 2,100+ video & gallery websites via the user's self-hosted Cobalt server. Use whenever the user asks to download a video/audio/post/gallery, extract MP3 audio for transcription/summarization, or preview media metadata.
---

# Cobalt Media Downloader Skill

Use the `cobalt_preview_media` and `cobalt_download_media` MCP tools to inspect or download media from YouTube, Threads, Instagram, X (Twitter), TikTok/Douyin, Xiaohongshu, Bluesky, Pixiv, Pinterest, Bilibili, and 2,100+ sites (powered by `yt-dlp`, `gallery-dl`, 6 native watermark-free social engines, and official `cobalt`).

## Guidelines
1. **Summarize / Transcribe a Video**:
   - Call `cobalt_download_media` with `mode: "audio"`, `audio_format: "mp3"`, and set `save_to_dir` to a local temporary or downloads directory so you receive the local `.mp3` path in `saved_paths` for transcription.
2. **Download Video / Post / Multi-Image Gallery for the User**:
   - Call `cobalt_download_media` with `mode: "auto"`, `engine_mode: "auto"` (and `quality: "1080"` unless the user specifies 4K/720p).
   - Return the direct download `url` (or `picker` items / local files from `saved_paths` if running on a chat platform like Telegram/Discord).
3. **Quick Metadata Check**:
   - Call `cobalt_preview_media` when you only need the title, author, duration, or thumbnail without downloading the media file.
