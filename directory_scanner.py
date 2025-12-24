import requests
from colorama import Fore, Style
import concurrent.futures
import time
import os

class DirectoryScanner:
    def __init__(self):
        self.wordlists = {
            'directories': self.load_wordlist('wordlists/common_directories.txt'),
            'files': self.load_wordlist('wordlists/common_files.txt'),
            'backup_extensions': self.load_wordlist('wordlists/backup_extensions.txt')
        }
        
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        }
        
        self.found_paths = []
        self.checked_count = 0
        self.start_time = None
    
    def load_wordlist(self, filename):
        """Load wordlist from file"""
        try:
            if os.path.exists(filename):
                with open(filename, 'r', encoding='utf-8') as f:
                    return [line.strip() for line in f if line.strip()]
            else:
                # Default wordlists if files don't exist
                if 'directories' in filename:
                    return ['admin', 'login', 'dashboard', 'wp-admin', 'phpmyadmin', 'cpanel']
                elif 'files' in filename:
                    return ['config.php', '.env', 'settings.json', 'database.sql']
                else:
                    return ['.bak', '.old', '.tmp', '.backup']
        except Exception as e:
            print(f"{Fore.YELLOW}[-] Error loading {filename}: {e}{Style.RESET_ALL}")
            return []
    
    def check_path(self, base_url, path):
        """Check if a specific path exists"""
        try:
            url = f"{base_url.rstrip('/')}/{path}"
            
            response = requests.get(
                url, 
                headers=self.headers, 
                timeout=5,
                allow_redirects=False
            )
            
            self.checked_count += 1
            
            # Analyze the response
            result = {
                'url': url,
                'status': response.status_code,
                'content_length': len(response.content),
                'headers': dict(response.headers)
            }
            
            # Determine type based on status code
            if response.status_code == 200:
                result['type'] = 'Found'
                result['severity'] = 'High'
                
                # Check if it's a real page or generic error
                if self.is_real_page(response):
                    result['confidence'] = 'High'
                else:
                    result['confidence'] = 'Low'
                    
            elif response.status_code == 403:
                result['type'] = 'Forbidden'
                result['severity'] = 'Medium'
                result['confidence'] = 'High'
                
            elif response.status_code in [301, 302]:
                result['type'] = 'Redirect'
                result['severity'] = 'Low'
                result['confidence'] = 'High'
                result['redirect_location'] = response.headers.get('Location', 'Unknown')
                
            elif response.status_code == 401:
                result['type'] = 'Unauthorized'
                result['severity'] = 'Medium'
                result['confidence'] = 'High'
                
            else:
                result['type'] = 'Other'
                result['severity'] = 'Info'
                result['confidence'] = 'Low'
            
            return result
            
        except requests.exceptions.Timeout:
            self.checked_count += 1
            return None
        except requests.exceptions.RequestException:
            self.checked_count += 1
            return None
    
    def is_real_page(self, response):
        """Check if a 200 response is a real page or generic error"""
        content = response.text.lower()
        
        # Common "not found" messages
        not_found_indicators = [
            '404', 'not found', 'page not found', 
            'error 404', 'file not found', '找不到页面'
        ]
        
        for indicator in not_found_indicators:
            if indicator in content:
                return False
        
        # Check content length (too small might be error page)
        if len(response.content) < 100:
            return False
        
        return True
    
    def print_progress(self, total):
        """Print scanning progress"""
        elapsed = time.time() - self.start_time
        rate = self.checked_count / elapsed if elapsed > 0 else 0
        
        print(f"\r{Fore.CYAN}[*] Progress: {self.checked_count}/{total} "
              f"({(self.checked_count/total*100):.1f}%) | "
              f"Rate: {rate:.1f}/sec | "
              f"Found: {len(self.found_paths)} | "
              f"Elapsed: {elapsed:.1f}s{Style.RESET_ALL}", end='')
    
    def scan_directories(self, target_url):
        """Scan for directories"""
        print(f"{Fore.YELLOW}[*] Scanning directories...{Style.RESET_ALL}")
        
        # Use threading for faster scanning
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures = []
            
            for directory in self.wordlists['directories']:
                future = executor.submit(self.check_path, target_url, directory)
                futures.append(future)
            
            # Process results as they complete
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    self.found_paths.append(result)
                    
                    # Print interesting findings immediately
                    if result['status'] == 200:
                        print(f"\n{Fore.RED}[!] FOUND: {result['url']} (Status: {result['status']}){Style.RESET_ALL}")
                    elif result['status'] == 403:
                        print(f"\n{Fore.YELLOW}[!] FORBIDDEN: {result['url']} (Status: {result['status']}){Style.RESET_ALL}")
                
                self.print_progress(len(self.wordlists['directories']))
        
        print()  # New line after progress
    
    def scan_files(self, target_url):
        """Scan for files"""
        print(f"\n{Fore.YELLOW}[*] Scanning files...{Style.RESET_ALL}")
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures = []
            
            for filename in self.wordlists['files']:
                future = executor.submit(self.check_path, target_url, filename)
                futures.append(future)
            
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    self.found_paths.append(result)
                    
                    if result['status'] == 200:
                        print(f"\n{Fore.RED}[!] FILE FOUND: {result['url']} (Status: {result['status']}){Style.RESET_ALL}")
                
                self.print_progress(len(self.wordlists['files']))
        
        print()
    
    def scan_backup_files(self, target_url):
        """Scan for backup files with extensions"""
        print(f"\n{Fore.YELLOW}[*] Scanning backup files...{Style.RESET_ALL}")
        
        # Common file names to combine with extensions
        base_files = ['index', 'config', 'database', 'backup', 'site', 'www']
        total_checks = len(base_files) * len(self.wordlists['backup_extensions'])
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures = []
            
            for base in base_files:
                for ext in self.wordlists['backup_extensions']:
                    filename = f"{base}{ext}"
                    future = executor.submit(self.check_path, target_url, filename)
                    futures.append(future)
            
            completed = 0
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    self.found_paths.append(result)
                    
                    if result['status'] == 200:
                        print(f"\n{Fore.RED}[!] BACKUP FOUND: {result['url']} (Status: {result['status']}){Style.RESET_ALL}")
                
                completed += 1
                print(f"\r{Fore.CYAN}[*] Backup scan: {completed}/{total_checks}{Style.RESET_ALL}", end='')
        
        print()
    
    def scan(self, target_url):
        """Main scan function"""
        print(Fore.GREEN + "=" * 70 + Style.RESET_ALL)
        print(Fore.YELLOW + "📁 ENHANCED DIRECTORY & FILE SCANNER" + Style.RESET_ALL)
        print(Fore.GREEN + "=" * 70 + Style.RESET_ALL)
        
        print(f"[*] Target: {target_url}")
        print(f"[*] Directories to test: {len(self.wordlists['directories'])}")
        print(f"[*] Files to test: {len(self.wordlists['files'])}")
        print(f"[*] Backup extensions: {len(self.wordlists['backup_extensions'])}")
        print(f"[*] Using User-Agent: {self.headers['User-Agent'][:50]}...")
        
        self.start_time = time.time()
        self.found_paths = []
        self.checked_count = 0
        
        # Run all scans
        self.scan_directories(target_url)
        self.scan_files(target_url)
        self.scan_backup_files(target_url)
        
        return self.found_paths
    
    def generate_report(self, results):
        """Generate a summary report"""
        print(Fore.GREEN + "\n" + "=" * 70 + Style.RESET_ALL)
        print(Fore.CYAN + "📊 SCAN RESULTS SUMMARY" + Style.RESET_ALL)
        print(Fore.GREEN + "=" * 70 + Style.RESET_ALL)
        
        # Categorize results
        found_200 = [r for r in results if r['status'] == 200]
        found_403 = [r for r in results if r['status'] == 403]
        found_redirect = [r for r in results if r['status'] in [301, 302]]
        found_401 = [r for r in results if r['status'] == 401]
        
        print(f"\n{Fore.RED}[!] PUBLICLY ACCESSIBLE (200): {len(found_200)}{Style.RESET_ALL}")
        for result in found_200[:5]:  # Show first 5
            print(f"    • {result['url']} (Length: {result['content_length']} bytes)")
        
        if len(found_200) > 5:
            print(f"    • ... and {len(found_200) - 5} more")
        
        print(f"\n{Fore.YELLOW}[!] FORBIDDEN (403): {len(found_403)}{Style.RESET_ALL}")
        for result in found_403[:3]:
            print(f"    • {result['url']}")
        
        print(f"\n{Fore.BLUE}[i] REDIRECTS (301/302): {len(found_redirect)}{Style.RESET_ALL}")
        for result in found_redirect[:3]:
            print(f"    • {result['url']} → {result.get('redirect_location', 'Unknown')}")
        
        print(f"\n{Fore.MAGENTA}[i] UNAUTHORIZED (401): {len(found_401)}{Style.RESET_ALL}")
        
        # Statistics
        elapsed = time.time() - self.start_time
        print(f"\n{Fore.GREEN}[✓] STATISTICS:{Style.RESET_ALL}")
        print(f"    • Total checks: {self.checked_count}")
        print(f"    • Total found: {len(results)}")
        print(f"    • Scan time: {elapsed:.2f} seconds")
        print(f"    • Checks/second: {self.checked_count/elapsed:.1f}")
        
        print(Fore.GREEN + "=" * 70 + Style.RESET_ALL)

def main():
    """Main function to run the directory scanner"""
    # Target URL
    target_url = "http://testphp.vulnweb.com"
    
    # Create scanner instance
    scanner = DirectoryScanner()
    
    # Run scan
    results = scanner.scan(target_url)
    
    # Generate report
    scanner.generate_report(results)

if __name__ == "__main__":
    main()