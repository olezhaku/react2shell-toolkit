from dotenv import load_dotenv
from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode
import os
from pathlib import Path

LOGIN_URL = "https://account.shodan.io/login"
BASE_SEARCH = "https://www.shodan.io/search?page=1"
OUT_FILE = Path("files/targets.txt")
QUERIES_FILE = Path("files/queries.txt")

BLOCK_MESSAGES = [
    "Please log in to use search filters.",
    "Please purchase a Shodan membership to access more than 2 pages of results.",
]

load_dotenv()
LOGIN = os.getenv("LOGIN")
PASSWORD = os.getenv("PASSWORD")


def build_search_url(query: str, page: int) -> str:
    """Build a Shodan search URL for a query and page number."""
    u = urlparse(BASE_SEARCH)
    q = dict(parse_qsl(u.query, keep_blank_values=True))
    q["query"] = query
    q["page"] = str(page)
    return urlunparse(u._replace(query=urlencode(q, doseq=True)))


def normalize_keep_scheme_host(url: str) -> str | None:
    try:
        u = urlparse(url)
        if u.scheme not in ("http", "https"):
            return None
        if not u.hostname:
            return None
        return urlunparse((u.scheme, u.hostname, "", "", "", ""))
    except Exception:
        return None


def load_existing(path: str) -> set[str]:
    if not os.path.exists(path):
        return set()
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return {line.strip() for line in f if line.strip()}


def append_new(path: str, items: list[str]) -> int:
    if not items:
        return 0
    with open(path, "a", encoding="utf-8") as f:
        for x in items:
            f.write(x + "\n")
    return len(items)


def load_queries(path: str) -> list[str]:
    """Load one query per line, ignoring blank lines and comments."""
    if not os.path.exists(path):
        return []
    qs = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                qs.append(line)
    return qs


with sync_playwright() as p:
    browser = p.chromium.launch(headless=False)
    context = browser.new_context()
    page = context.new_page()

    # Authenticate before opening search result pages.
    page.goto(LOGIN_URL)
    page.fill('input[name="username"]', LOGIN)
    page.fill('input[name="password"]', PASSWORD)
    page.click('input[type="submit"][value="Login"]')
    page.wait_for_load_state("networkidle")

    existing = load_existing(OUT_FILE)
    print(f"[*] Already in file: {len(existing)}")

    queries = load_queries(QUERIES_FILE)
    if not queries:
        print(f"[!] No queries found in {QUERIES_FILE}")
    else:
        print(f"[*] Loaded {len(queries)} queries from {QUERIES_FILE}")

    for idx, query in enumerate(queries, start=1):
        print(f"\n{'='*80}")
        print(f"[*] Query {idx}/{len(queries)}: {query}")
        print(f"{'='*80}")

        for page_num in range(1, 50):  # Limit the number of pages per query.
            url = build_search_url(query, page_num)
            print(f"[*] Opening page={page_num}: {url}")

            try:
                page.goto(url, wait_until="domcontentloaded", timeout=30000)
                page.wait_for_load_state("networkidle", timeout=30000)
            except PWTimeout:
                print(f"[!] Timeout on page={page_num}, stop this query.")
                break

            html = page.content()
            hit = next((m for m in BLOCK_MESSAGES if m in html), None)
            if hit:
                print(f"[!] Blocked/limited: {hit} (stop at page={page_num})")
                break  # Continue with the next query.

            loc = page.locator('a.text-danger[href^="http"]')
            count = loc.count()
            if count == 0:
                print(f"[!] No result links on page={page_num}, stop this query.")
                break

            new_items = []
            for i in range(count):
                href = loc.nth(i).get_attribute("href")
                norm = normalize_keep_scheme_host(href)
                if not norm:
                    continue
                if norm not in existing:
                    existing.add(norm)
                    new_items.append(norm)

            added = append_new(OUT_FILE, new_items)
            print(
                f"[+] Page {page_num}: found {count}, added {added}, total unique {len(existing)}"
            )

    context.close()
    browser.close()

print(f"\n[*] Done. Total unique targets: {len(existing)}")
