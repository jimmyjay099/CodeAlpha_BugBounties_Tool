import requests
from bs4 import BeautifulSoup

def crawl(url):
    print(f"[*] Crawling website: {url}")
    visited = set()
    to_visit = [url]
    pages = []
    
    while to_visit:
        current_url = to_visit.pop(0)
        visited.add(current_url)
        
        response = requests.get(current_url)
        soup = BeautifulSoup(response.text, 'lxml')
        
        pages.append(current_url)
        
        for link in soup.find_all('a'):
            href = link.get('href')
            if href and href not in visited:
                to_visit.append(href)
    
    return pages
