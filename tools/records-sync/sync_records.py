"""Sync the 唱片簿 Google Sheet (published as CSV) into _data/records.json.

Run from the repo root:  python tools/records-sync/sync_records.py
Standard library only, so it runs on GitHub Actions without installing anything.

Safety rules:
- Any network error or a missing required column -> exit 1 and leave records.json untouched.
- A bad row is skipped with a warning; the other rows still publish.
- Existing slugs (URLs), covers and auto tags are reused, so editing a row never breaks its link.
"""
import csv, hashlib, io, json, os, re, sys, unicodedata, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

SHEET = 'https://docs.google.com/spreadsheets/d/e/2PACX-1vQDb6DVF29TMjnz5kDrm_WYfLaRVUsr8mfopasRcGh2JRof8lNoB8yqsXr0CT5qUxzbSmBej9KobOvB/pub'
GID_MAIN, GID_GENRES = '10422226', '714227132'
# Public read-only key, already embedded in _includes/sidebar-home.html
LASTFM_KEY = os.environ.get('LASTFM_API_KEY', '2a5eb9b6f72653b72899d26f79b845c0')
OUT = Path('_data/records.json')

COLS = {'公開': 'pub', '加入日期': 'added', 'Spotify 專輯連結': 'album_url', '歌手': 'artist', '作品名': 'title',
        '類型': 'fmt', '發行日': 'date', '風格': 'tags', '一句推薦': 'pitch', '推薦先聽': 'start_url',
        '短評': 'review', '完整文章': 'post', '封面網址': 'cover_url'}
REQUIRED = ('公開', '歌手', '作品名')
FMT = {'專輯': 'AL', 'al': 'AL', 'ep': 'EP', '單曲': 'SG', 'sg': 'SG', 'single': 'SG'}
YES = {'是', 'yes', 'y', 'true', 'v', '✓', '✔', '1'}
# 「加入日期」留空時用今天；時區跟使用者電腦一致（git commit 顯示 +0200）
TODAY = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime('%Y-%m-%d')

warnings = []
def warn(row, msg): warnings.append(f'第 {row} 列：{msg}')


def fetch(url, timeout=20):
    req = urllib.request.Request(url, headers={'User-Agent': 'records-sync/1.0'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode('utf-8-sig')


def sheet_csv(gid):
    return list(csv.reader(io.StringIO(fetch(f'{SHEET}?gid={gid}&single=true&output=csv'))))


def oembed(kind, sid):
    try:
        d = json.loads(fetch('https://open.spotify.com/oembed?url=' + urllib.parse.quote(f'https://open.spotify.com/{kind}/{sid}', safe='')))
        return d
    except Exception as e:
        return {'_error': str(e)}


def lastfm_tags(artist, allowed):
    try:
        d = json.loads(fetch('https://ws.audioscrobbler.com/2.0/?' + urllib.parse.urlencode(
            {'method': 'artist.gettoptags', 'artist': artist, 'api_key': LASTFM_KEY, 'format': 'json', 'autocorrect': 1})))
        names = [t['name'].strip().lower() for t in d.get('toptags', {}).get('tag', [])]
    except Exception:
        return []
    return [n for n in names if n in allowed][:2]


def norm_date(s):
    m = re.match(r'^\s*(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})', s or '')
    return f'{m[1]}-{int(m[2]):02d}-{int(m[3]):02d}' if m else ''


def spotify_id(url, kind):
    m = re.search(rf'(?:open\.spotify\.com/(?:intl-[a-z-]+/)?{kind}/|spotify:{kind}:)([A-Za-z0-9]{{22}})', url or '')
    return m[1] if m else ''


def safe_url(u):
    u = (u or '').strip()
    return u if re.match(r'^(https?://|/)', u) else ''


def record_key(spotify, artist, title):
    if spotify: return 'sp:' + spotify
    return 'at:' + unicodedata.normalize('NFKC', f'{artist}|{title}').lower().replace(' ', '')


def make_slug(artist, title, key, taken):
    raw = f'{artist} {title}'
    ascii_part = unicodedata.normalize('NFKD', raw).encode('ascii', 'ignore').decode().lower()
    base = re.sub(r'[^a-z0-9]+', '-', ascii_part).strip('-')[:60].strip('-')
    lost = any(ord(c) > 127 for c in unicodedata.normalize('NFKC', raw))  # 日文等字元無法轉成英數
    if not base or lost:
        base = (base + '-' if base else 'r-') + hashlib.sha1(key.encode()).hexdigest()[:6]
    slug, n = base, 2
    while slug in taken:
        slug, n = f'{base}-{n}', n + 1
    return slug


def main():
    try:
        rows = sheet_csv(GID_MAIN)
        genres = [r[0].strip().lower() for r in sheet_csv(GID_GENRES)[1:] if r and r[0].strip()]
    except Exception as e:
        print(f'錯誤：讀不到 Google 試算表（{e}），這次不更新。'); return 1

    header = [h.strip() for h in rows[0]] if rows else []
    missing = [c for c in REQUIRED if c not in header]
    if missing:
        print(f'錯誤：試算表第一列找不到欄位 {missing}，請檢查欄位名稱有沒有被改掉。這次不更新。'); return 1
    idx = {COLS[h]: i for i, h in enumerate(header) if h in COLS}

    old = json.loads(OUT.read_text(encoding='utf-8')) if OUT.exists() else []
    by_key = {record_key(o.get('spotify', ''), o['artist'], o['title']): o for o in old}
    taken = {o['slug'] for o in old}
    allowed = set(genres)
    seen, out = set(), []

    for n, row in enumerate(rows[1:], 2):
        if not any(c.strip() for c in row): continue
        g = lambda k: (row[idx[k]].strip() if k in idx and idx[k] < len(row) else '')
        if g('pub').lower() not in YES: continue
        artist, title = g('artist'), g('title')
        if not artist or not title:
            warn(n, '歌手或作品名是空的，略過'); continue

        sp = spotify_id(g('album_url'), 'album')
        if g('album_url') and not sp: warn(n, 'Spotify 專輯連結看不懂，請貼 open.spotify.com/album/... 的網址')
        key = record_key(sp, artist, title)
        if key in seen:
            warn(n, f'跟前面重複（{artist}《{title}》），略過'); continue
        seen.add(key)
        prev = by_key.get(key, {})

        rec = {'slug': prev.get('slug') or make_slug(artist, title, key, taken)}
        taken.add(rec['slug'])
        rec['added'] = norm_date(g('added')) or prev.get('added') or TODAY
        rec['date'] = norm_date(g('date'))
        if not rec['date']: warn(n, '發行日空白或格式不對（要像 2023-08-18），先不顯示日期')
        fmt = g('fmt')
        rec['fmt'] = FMT.get(fmt.lower(), FMT.get(fmt, fmt.upper() if fmt.upper() in ('AL', 'EP', 'SG') else 'AL'))
        rec['artist'], rec['title'] = artist, title

        tags = [t.strip().lower() for t in re.split(r'[,，、]', g('tags')) if t.strip()]
        if tags:
            rec['tags'], rec['tags_auto'] = list(dict.fromkeys(tags)), False
        elif prev.get('tags_auto') and prev.get('tags') and prev.get('artist') == artist:
            rec['tags'], rec['tags_auto'] = prev['tags'], True
        else:
            rec['tags'], rec['tags_auto'] = lastfm_tags(artist, allowed), True

        rec['spotify'] = sp
        cover_url = safe_url(g('cover_url'))
        if cover_url:
            rec['cover'] = rec['cover_l'] = cover_url
        elif sp and prev.get('spotify') == sp and prev.get('cover'):
            rec['cover'], rec['cover_l'] = prev['cover'], prev.get('cover_l') or prev['cover']
        elif sp:
            d = oembed('album', sp)
            m = re.search(r'/image/([0-9a-f]+)', d.get('thumbnail_url', ''))
            if m:
                h = m[1]
                rec['cover'] = 'https://i.scdn.co/image/' + h
                rec['cover_l'] = 'https://i.scdn.co/image/' + h.replace('00001e02', '0000b273')
            else:
                rec['cover'] = rec['cover_l'] = ''
                warn(n, f'抓不到 Spotify 封面（{d.get("_error", "沒有封面")}）')
        else:
            rec['cover'] = rec['cover_l'] = ''

        rec['pitch'] = g('pitch')
        tid = spotify_id(g('start_url'), 'track')
        if g('start_url') and not tid: warn(n, '推薦先聽看不懂，請貼 open.spotify.com/track/... 的歌曲網址')
        if tid:
            pstart = prev.get('start') or {}
            name = pstart.get('name') if pstart.get('id') == tid else oembed('track', tid).get('title', '')
            rec['start'] = {'name': name or '', 'id': tid}
        else:
            rec['start'] = None
        rec['review'] = g('review')
        rec['post'] = safe_url(g('post'))
        if g('post') and not rec['post']: warn(n, '完整文章的網址要以 https:// 開頭')
        out.append(rec)

    if not out and old:
        print('錯誤：試算表裡一張公開的作品都沒有，可能是讀取出了問題。為了安全，這次不更新。'); return 1

    text = '[\n' + ',\n'.join('  ' + json.dumps(r, ensure_ascii=False, separators=(',', ':')) for r in out) + '\n]\n'
    changed = not OUT.exists() or OUT.read_text(encoding='utf-8') != text
    if changed: OUT.write_text(text, encoding='utf-8', newline='\n')
    print(f'完成：{len(out)} 張公開作品，{"有變動，已更新" if changed else "沒有變動"}。')
    for w in warnings: print('  注意 ' + w)
    return 0


if __name__ == '__main__':
    sys.exit(main())
