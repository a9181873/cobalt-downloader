"""yt-dlp extractor plugin for Meta Threads (threads.com / threads.net).

Primary path: Queries BarcelonaPermalinkMobilePostColumnPageQuery GraphQL directly
with Sec-Fetch CORS headers (no cookies required for public posts, avoids HTML 429s).
Fallback path: Parses embedded data-sjs JSON from authenticated HTML pages (for
/share/ shortlinks or private/age-gated posts when cookies are provided).
"""

import json
import re

from yt_dlp.extractor.instagram import InstagramBaseIE
from yt_dlp.utils import (
    ExtractorError,
    decode_base_n,
    int_or_none,
    str_or_none,
    traverse_obj,
    url_or_none,
    urlencode_postdata,
)

_ENCODING_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

_GRAPHQL_DOC_ID = '26742885138663415'
_GRAPHQL_FRIENDLY_NAME = 'BarcelonaPermalinkMobilePostColumnPageQuery'
_WEB_UA = (
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
    'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36'
)
_GRAPHQL_BOOL_PROVIDERS = (
    'BarcelonaHasDearAlgoConsumption',
    'BarcelonaIsLoggedIn',
    'BarcelonaHasEventBadge',
    'BarcelonaThreadsWebCachingImprovements',
    'BarcelonaIsSearchDiscoveryEnabled',
    'BarcelonaHasCommunities',
    'BarcelonaHasGameScoreShare',
    'BarcelonaHasPublicViewCountCard',
    'BarcelonaHasScorecardCommunity',
    'BarcelonaHasMusic',
    'BarcelonaHasGhostPostEmojiActivation',
    'BarcelonaOptionalCookiesEnabled',
    'BarcelonaHasDearAlgoWebProduction',
    'BarcelonaIsCrawler',
    'BarcelonaHasDisplayNames',
    'BarcelonaHasCommunityTopContributors',
    'BarcelonaCanSeeSponsoredContent',
    'BarcelonaShouldShowFediverseM075Features',
    'BarcelonaIsInternalUser',
)


class ThreadsIE(InstagramBaseIE):
    IE_NAME = 'threads'
    IE_DESC = 'Meta Threads (threads.com / threads.net)'
    _VALID_URL = r'''(?x)
        https?://(?:www\.)?threads\.(?:com|net)/
        (?:
            @?(?!share/)(?P<user>[^/?#]+)/post/(?P<code>[\w-]+)
            |post/(?P<pcode>[\w-]+)
            |t/(?P<tcode>[\w-]+)
            |share/(?P<share>[\w-]+)
        )'''
    _BASE_URL = 'https://www.threads.com/'
    _COOKIE_DOMAINS = (
        'threads.com', '.threads.com', 'www.threads.com',
        'threads.net', '.threads.net',
        'instagram.com', '.instagram.com', 'www.instagram.com',
    )

    def _query_graphql(self, shortcode, referer_url):
        post_pk = str(decode_base_n(shortcode[:11], table=_ENCODING_CHARS))
        cookies = self._get_cookies('https://www.threads.com') or self._get_cookies('https://www.instagram.com')
        is_logged_in = bool(cookies.get('sessionid'))
        csrf_token = cookies.get('csrftoken').value if cookies.get('csrftoken') else '1'
        variables = {
            'postID': post_pk,
            **{
                f'__relay_internal__pv__{provider}relayprovider': False
                for provider in _GRAPHQL_BOOL_PROVIDERS
            },
        }
        if is_logged_in:
            variables['__relay_internal__pv__BarcelonaIsLoggedInrelayprovider'] = True
        data = self._download_json(
            'https://www.threads.com/api/graphql',
            shortcode,
            note='Downloading Threads post metadata via GraphQL',
            fatal=False,
            data=urlencode_postdata({
                'lsd': '1',
                'variables': json.dumps(variables, separators=(',', ':')),
                'doc_id': _GRAPHQL_DOC_ID,
            }),
            headers={
                'Accept': '*/*',
                'Accept-Language': 'en-US,en;q=0.9',
                'Cache-Control': 'no-cache',
                'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
                'Origin': 'https://www.threads.com',
                'Pragma': 'no-cache',
                'Referer': referer_url,
                'Sec-Fetch-Dest': 'empty',
                'Sec-Fetch-Mode': 'cors',
                'Sec-Fetch-Site': 'same-origin',
                'User-Agent': _WEB_UA,
                'X-ASBD-ID': '129477',
                'X-CSRFToken': csrf_token,
                'X-FB-Friendly-Name': _GRAPHQL_FRIENDLY_NAME,
                'X-FB-LSD': '1',
                'X-IG-App-ID': '238260118697367',
                'X-Requested-With': 'XMLHttpRequest',
            },
        )
        return traverse_obj(data, ('data', 'media', {dict}))

    @staticmethod
    def _iter_sjs_blobs(webpage):
        for m in re.finditer(
                r'<script[^>]+type=["\']application/json["\'][^>]*data-sjs[^>]*>(.+?)</script>',
                webpage, re.DOTALL):
            try:
                yield json.loads(m.group(1))
            except json.JSONDecodeError:
                continue

    @classmethod
    def _find_posts(cls, obj):
        stack = [obj]
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                if isinstance(cur.get('code'), str) and (
                        'video_versions' in cur or 'carousel_media' in cur or 'image_versions2' in cur):
                    yield cur
                stack.extend(cur.values())
            elif isinstance(cur, list):
                stack.extend(cur)

    def _pick_post_from_html(self, webpage, code):
        posts = [p for blob in self._iter_sjs_blobs(webpage) for p in self._find_posts(blob)]
        if code:
            for post in posts:
                if post.get('code') == code:
                    return post
        return posts[0] if posts else None

    @staticmethod
    def _resolve_media_node(post):
        def has_video(node):
            return bool(
                node.get('video_versions')
                or traverse_obj(node, ('carousel_media', ..., 'video_versions'))
            )

        if has_video(post):
            return post
        for path in (
            ('text_post_app_info', 'linked_inline_media'),
            ('text_post_app_info', 'share_info', 'quoted_post'),
            ('text_post_app_info', 'share_info', 'reposted_post'),
        ):
            candidate = traverse_obj(post, (*path, {dict}))
            if candidate and has_video(candidate):
                return candidate
        return post

    def _build_video_entry(self, media, base_info, entry_id):
        orig_w = int_or_none(media.get('original_width'))
        orig_h = int_or_none(media.get('original_height'))
        formats = []
        raw_versions = [v for v in (media.get('video_versions') or []) if url_or_none(v.get('url'))]
        # Threads lists highest bitrate first (type 101, then 102, 103).
        # Reverse or assign descending quality so yt-dlp picks type 101 (HD) first!
        total = len(raw_versions)
        for idx, fmt in enumerate(raw_versions):
            vtype = fmt.get('type')
            priority = 100 if vtype == 101 else (total - idx)
            formats.append({
                'format_id': str(vtype) if vtype is not None else f'mp4-{idx}',
                'url': fmt['url'],
                'ext': 'mp4',
                'vcodec': 'avc1',
                'acodec': 'mp4a',
                'width': int_or_none(fmt.get('width')) or orig_w,
                'height': int_or_none(fmt.get('height')) or orig_h,
                'quality': priority,
                'http_headers': {'Referer': self._BASE_URL},
            })

        if not formats:
            return None

        thumbnails = [
            {
                'url': t['url'],
                'width': int_or_none(t.get('width')),
                'height': int_or_none(t.get('height')),
            }
            for t in traverse_obj(media, ('image_versions2', 'candidates', ..., {dict}))
            if url_or_none(t.get('url'))
        ]

        return {
            **base_info,
            'id': entry_id,
            'formats': formats,
            'thumbnails': thumbnails or None,
        }

    def _real_extract(self, url):
        mobj = self._match_valid_url(url)
        code = mobj.group('code') or mobj.group('pcode') or mobj.group('tcode')
        share_code = mobj.group('share')
        display_id = code or share_code

        post = None
        if code:
            post = self._query_graphql(code, url)

        # Fallback to HTML page parsing (for /share/ shortlinks or private posts with cookies)
        if not post:
            webpage_res = self._download_webpage_handle(
                url,
                display_id,
                fatal=False,
                headers={
                    'User-Agent': _WEB_UA,
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                    'Accept-Language': 'en-US,en;q=0.9',
                    'Sec-Fetch-Dest': 'document',
                    'Sec-Fetch-Mode': 'navigate',
                    'Sec-Fetch-Site': 'none',
                },
            )
            if webpage_res:
                webpage, urlh = webpage_res
                final_m = self._match_valid_url(urlh.url)
                if final_m:
                    resolved = final_m.group('code') or final_m.group('pcode') or final_m.group('tcode')
                    if resolved and resolved != code:
                        code = resolved
                        post = self._query_graphql(code, urlh.url)
                if not post:
                    post = self._pick_post_from_html(webpage, code)

        if not post:
            raise ExtractorError(
                '無法取得此 Threads 貼文：可能設有「年齡限制 (18+)」或為「私人帳號」，請點右上角 ⚙️ 設定貼入 cookies.txt 即可解鎖！',
                expected=True,
            )

        code = post.get('code') or code or display_id
        username = traverse_obj(post, ('user', 'username', {str})) or mobj.group('user') or 'threads'
        full_name = traverse_obj(post, ('user', 'full_name', {str})) or username
        caption = traverse_obj(post, ('caption', 'text', {str})) or ''
        clean_title = re.sub(r'\s+', ' ', caption).strip()[:80] if caption else f'Threads @{username} {code}'

        base_info = {
            'title': clean_title,
            'description': caption or None,
            'uploader': full_name,
            'uploader_id': str_or_none(traverse_obj(post, ('user', 'pk'))),
            'channel': username,
            'webpage_url': f'https://www.threads.com/@{username}/post/{code}',
            'timestamp': int_or_none(post.get('taken_at')),
            'like_count': int_or_none(post.get('like_count')),
        }

        media_node = self._resolve_media_node(post)
        carousel = [
            m for m in traverse_obj(media_node, ('carousel_media', ..., {dict}))
            if m.get('video_versions')
        ]
        if carousel:
            entries = [
                self._build_video_entry(item, base_info, f'{code}_{i}')
                for i, item in enumerate(carousel, start=1)
            ]
            entries = [e for e in entries if e]
            if len(entries) == 1:
                entries[0]['id'] = code
                return entries[0]
            if entries:
                return self.playlist_result(entries, code, clean_title, caption)

        single = self._build_video_entry(media_node, base_info, code)
        if not single:
            raise ExtractorError('THREADS_NO_VIDEO: 此 Threads 貼文不含影片', expected=True)
        return single
