# 🛡️ PhishGuard
### *AI-Enhanced URL, IP & File Threat Detection System*

PhishGuard is a modern cybersecurity web application built with **Django**, integrating the **VirusTotal API** and **OpenAI GPT API** to detect malicious **URLs, IP addresses**, and **files**.  
It provides real-time threat intelligence, heuristic fallback detection, visual analysis using pie charts, and a complete library of security awareness tips.

---

## 🚀 Features

### 🔗 URL Scanner
- Uses **VirusTotal URL Scan API**
- Shows vendor verdict counts (malicious / suspicious / harmless / undetected)
- Displays **interactive pie chart** using Chart.js
- Falls back to **heuristic detection** if API limits are hit
- Detects phishing, malware-hosting, and suspicious URLs

### 🌐 IP Reputation Checker
- Uses **VirusTotal IP reputation endpoint**
- Shows IP analysis stats
- Visualized via pie chart
- Detects malicious servers, botnet IPs, scanners, etc.

### 📁 File Scanner
- Upload documents, executables, archives, and more
- Supports **password-protected ZIPs**
- Scans using VirusTotal’s **file analysis engine**
- Displays vendor results + pie chart
- Detects malware, trojans, spyware, malicious macros, etc.

### 🤖 AI-Generated Security Tips
- Uses **OpenAI GPT API**
- Generates context-aware safety recommendations after each scan
- Example: phishing URL → AI advises on safe browsing habits

### 🔐 Security Tips Library
- Tips stored in a `tips.json` file
- Categorized (URL safety, email safety, device safety, general hygiene, etc.)
- Search and filter support
- Clean dark-mode UI for readability

### 🎨 Modern Dark UI
- Fully dark-themed interface
- Designed & polished using **Vercel v0**
- Responsive and visually consistent

---

## 🧠 Architecture

```
User Input
   ↓
Django View
   ↓
VirusTotal API  →  JSON Analysis → Pie Chart + AI Tips + Verdict
   ↓
Heuristic Scanner (fallback)
```

---

## 🛠️ Tech Stack

**Backend:** Python, Django  
**Frontend:** HTML5, CSS, Tailwind/Bootstrap, JavaScript, Chart.js  
**APIs:** VirusTotal v3 API, OpenAI GPT API  
**Other:** Heuristic analysis, JSON-based tips library, async polling, responsive UI

---

## 🔑 API Keys Required

VirusTotal:
```
VT_API_KEY="your_virustotal_api_key"
```

OpenAI:
```
OPENAI_API_KEY="your_openai_api_key"
```

---

## 📦 Installation

```
git clone https://github.com/yourusername/phishguard.git
cd phishguard

python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

pip install -r requirements.txt
python manage.py runserver
```

Visit → http://127.0.0.1:8000/

---

## 🧪 Testing

**URL:**  
https://testsafebrowsing.appspot.com/s/phishing.html  

**IP:**  
8.8.8.8  

**File:**  
Samples from MalwareBazaar / TheZoo

---

## ⚠️ Limitations

- Depends on VirusTotal & OpenAI APIs  
- Free VirusTotal API: 4 req/min, 500/day, 32MB max file size  
- Vendor disagreement possible  
- File scan delay: 30–60s  
- No email spam module yet  

---

## 🔮 Future Enhancements

- Email phishing detection  
- More security APIs (AbuseIPDB, Hybrid Analysis)  
- User login + scan history  
- Browser extension  
- ML-based phishing model (optional)  

---

## 👤 Author  
**JK**
