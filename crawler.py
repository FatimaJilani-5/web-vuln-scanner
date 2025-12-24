import asyncio
import aiohttp
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import sys

class EnhancedCrawler:
    def __init__(self, base_url, max_depth=2):
        self.base_url = base_url
        self.max_depth = max_depth
        
        # Data containers
        self.visited = set()
        self.internal_urls = set()
        self.external_urls = set()
        self.vulnerable_candidates = set()

    def is_internal(self, url):
        try:
            parsed = urlparse(url)
            # Ignore non-http links (mailto, javascript, etc.)
            if parsed.scheme and parsed.scheme not in ['http', 'https']:
                return False

            base_domain = urlparse(self.base_url).netloc
            target_domain = parsed.netloc
            # It's internal if domains match or if it's a relative path
            return base_domain == target_domain or target_domain == ""
        except:
            return False

    async def fetch(self, session, url):
        """
        Asynchronous function to download a page.
        """
        try:
            # We use aiohttp instead of requests for speed
            async with session.get(url, timeout=5, headers={"User-Agent": "Scanner/1.0"}) as response:
                return await response.text()
        except Exception:
            return None

    async def crawl_page(self, session, url, depth):
        """
        The main crawling logic (now async).
        """
        if depth > self.max_depth or url in self.visited:
            return

        print(f"[*] Crawling (Depth {depth}): {url}")
        self.visited.add(url)
        self.internal_urls.add(url)

        # Check for parameters immediately
        if "?" in url and "=" in url:
            if url not in self.vulnerable_candidates:
                print(f"    [!] Found Target: {url}")
                self.vulnerable_candidates.add(url)

        # Download the HTML
        html = await self.fetch(session, url)
        if not html:
            return

        # Parse HTML
        soup = BeautifulSoup(html, "html.parser")
        
        # We will collect all tasks (sub-pages) to run them at the same time
        tasks = []

        # 1. FIND LINKS
        for link in soup.find_all("a", href=True):
            href = link['href']
            full_url = urljoin(url, href).split("#")[0]

            if self.is_internal(full_url):
                # If internal, we add it to our "To Do" list (Recursion)
                if full_url not in self.visited:
                    task = self.crawl_page(session, full_url, depth + 1)
                    tasks.append(task)
            else:
                # If external, just save it
                if "http" in full_url and full_url not in self.external_urls:
                    self.external_urls.add(full_url)

        # 2. FIND FORMS (The Pro Feature)
        for form in soup.find_all("form", action=True):
            action = form['action']
            full_url = urljoin(url, action).split("#")[0]
            
            if self.is_internal(full_url):
                if full_url not in self.vulnerable_candidates:
                    print(f"    [!] Found Form Action: {full_url}")
                    self.vulnerable_candidates.add(full_url)

        # Run all found links in parallel (This is the SPEED boost)
        if tasks:
            await asyncio.gather(*tasks)

    async def start_async(self):
        """
        This is the missing bridge! It creates the session and starts the crawl.
        """
        print(f"--- Starting Enhanced Async Crawl on {self.base_url} ---")
        async with aiohttp.ClientSession() as session:
            await self.crawl_page(session, self.base_url, 0)
        print("--- Crawling Finished ---")

    def start(self):
        """
        Helper function to run the async loop easily.
        """
        # Windows-specific fix for asyncio errors
        if sys.platform.startswith('win'):
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

        try:
            asyncio.run(self.start_async())
        except KeyboardInterrupt:
            print("\nStopped by user.")

# TEST BLOCK (Runs only if you execute this file directly)
if __name__ == "__main__":
    target = "http://testphp.vulnweb.com"
    scanner = EnhancedCrawler(target, max_depth=2)
    scanner.start()

    print("\n[+] SUMMARY REPORT:")
    print(f"Total Pages Visited: {len(scanner.visited)}")
    print(f"External Links Found: {len(scanner.external_urls)}")
    print(f"SQLi/XSS Candidates: {len(scanner.vulnerable_candidates)}")
    
    print("\n[+] VULNERABLE CANDIDATES:")
    for url in scanner.vulnerable_candidates:
        print(url)