---
name: cobalt-downloader
description: Download videos, MP3 audio, GIFs, and images from YouTube, Threads (threads.com/threads.net), X (Twitter, x.com, fxtwitter, vxtwitter, t.co), Instagram, TikTok, Bilibili, Facebook, and 1,800+ websites via the user's self-hosted Cobalt server. Use whenever the user asks to download a video/audio/post, extract MP3 audio for transcription/summarization, or preview media metadata.
---

# Cobalt Media Downloader Skill

Use the `cobalt_preview_media` and `cobalt_download_media` MCP tools to inspect or download media from YouTube, Threads, X (Twitter), Instagram, TikTok, Bilibili, and 1,800+ sites.

## Guidelines
1. **Summarize / Transcribe a Video**:
   - Call `cobalt_download_media` with `mode: "audio"`, `audio_format: "mp3"`, and set `save_to_dir` to a local temporary or downloads directory so you receive the local `.mp3` path in `saved_paths` for transcription.
2. **Download Video / Post for the User**:
   - Call `cobalt_download_media` with `mode: "auto"`, `engine_mode: "auto"` (and `quality: "1080"` unless the user specifies 4K/720p).
   - Return the direct download `url` (or send the local file from `saved_paths` if running on a chat platform like Telegram/Discord).
3. **Quick Metadata Check**:
   - Call `cobalt_preview_media` when you only need the title, author, duration, or thumbnail without downloading the media file.
