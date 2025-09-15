# 🛡 CodeAlpha Bug Bounties Tool

CodeAlpha Bug Bounties Tool is a lightweight **Web + Code Vulnerability Scanner** built as part of my **CodeAlpha Cyber Security Internship (Task 1)**.  
It automates the process of scanning websites and source code for common vulnerabilities and generates professional reports for developers and security teams.

---

## 🚀 Features

### 🔍 Static Code Analysis
- Detects insecure functions like `eval`, `exec`, `os.system`
- Flags **hardcoded passwords, secrets, and API keys**
- Highlights **dangerous file operations** and risky code patterns

### 🌐 Web Vulnerability Scanning
- **SQL Injection** (error-based & time-based)
- **Cross-Site Scripting (XSS)**
- **CSRF Token Missing Detection**
- **Directory Traversal**
- **Command Injection**
- **Robots.txt Enumeration**
- **Missing Security Headers**
- Basic API security & fuzzing checks

### 📊 Reporting
- Generates **JSON** report (machine-readable)
- Generates **HTML** report (developer-friendly, easy to share)

---

## ⚙️ Installation

Clone this repository and install dependencies:

```bash
git clone https://github.com/jimmyjay099/CodeAlpha_BugBounties_Tool.git
cd CodeAlpha_BugBounties_Tool
pip install -r requirements.txt
🖥 Usage
1️⃣ Web Scan
bash
Copy code
python main.py --mode web --target http://testphp.vulnweb.com
2️⃣ Code Scan
bash
Copy code
python main.py --mode code --target path/to/code
3️⃣ Both
bash
Copy code
python main.py --mode both --target http://testphp.vulnweb.com
When the scan completes, reports are saved in the project directory as:

vulnxplore_bb_result.json

vulnxplore_bb_report.html

Open the HTML report in your browser for a clean, visual summary.
