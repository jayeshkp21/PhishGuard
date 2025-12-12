from django.shortcuts import render
from .utils import check_url_with_virustotal, check_ip_with_virustotal,generate_ai_tips, scan_file_with_virustotal
from django.conf import settings
import os,json

def home(request):
    return render(request, "home.html")

# ---------------- URL Check ----------------
def check_url(request):
    """
    POST: gets 'url', runs VirusTotal scan w/ safe fallback,
          returns result.html with stats + pie chart
    GET:  returns home
    """
    if request.method == "POST":
        url = (request.POST.get("url") or "").strip()
        if not url:
            # Back to home with an error message
            return render(request, "home.html", {"error": "Please enter a URL to scan."})

        result = check_url_with_virustotal(url)

        # Normalize stats so template never breaks
        stats = result.get("stats") or {}
        stats = {
            "harmless": int(stats.get("harmless", 0)),
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "undetected": int(stats.get("undetected", 0)),
        }

        ctx = {
            "url": result.get("url", url),
            "verdict": result.get("verdict", "unknown"),
            "source": result.get("source", "VirusTotal"),
            "reason": result.get("reason", ""),
            "status": result.get("status", "success"),
            "stats": stats,
            "error": result.get("error"),
        }
        
        if ctx["verdict"] in ["phishing", "suspicious", "malicious"]:
            ctx["ai_tips"] = generate_ai_tips(ctx["verdict"], "URL", url)
        return render(request, "result.html", ctx)

    return render(request, "home.html")

# ---------------- IP Check ----------------
def check_ip(request):
    """
    GET:  render ip_check.html with form
    POST: run VT ip reputation, show counts + pie chart
    """
    result = None
    if request.method == "POST":
        ip = (request.POST.get("ip") or "").strip()
        if ip:
            vt = check_ip_with_virustotal(ip)

            stats = vt.get("stats") or {}
            stats = {
                "harmless": int(stats.get("harmless", 0)),
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
                "undetected": int(stats.get("undetected", 0)),
            }

            result = {
                "ip": vt.get("ip", ip),
                "status": vt.get("status", "success"),
                "source": vt.get("source", "VirusTotal"),
                "verdict": vt.get("verdict", "unknown"),
                "reason": vt.get("reason", ""),
                "stats": stats,
                "error": vt.get("error"),
            }
            
            if result["verdict"] in ["malicious", "suspicious"]:
                result["ai_tips"] = generate_ai_tips(result["verdict"], "IP address", ip)

    return render(request, "ip_check.html", {"result": result})

def scan_file(request):
    if request.method == "POST" and request.FILES.get("file"):
        file_obj = request.FILES["file"]
        password = request.POST.get("password", "").strip() or None
        result = scan_file_with_virustotal(file_obj, password=password)

        ai_tips = None
        if result.get("status") == "success":
            if result["stats"].get("malicious", 0) > 0 or result["stats"].get("suspicious", 0) > 0:
                try:
                    from openai import OpenAI
                    client = OpenAI(api_key=settings.OPENAI_API_KEY)
                    prompt = f"Provide security advice for a file flagged as malicious/suspicious. Stats: {result['stats']}"
                    resp = client.chat.completions.create(
                        model="gpt-4o-mini",
                        messages=[{"role": "user", "content": prompt}]
                    )
                    ai_tips = resp.choices[0].message.content
                except Exception as e:
                    ai_tips = f"⚠️ Error fetching AI tips: {e}"

        return render(request, "file_result.html", {"result": result, "ai_tips": ai_tips})

    return render(request, "file_upload.html")


# ---------------- Static Tips ----------------
def tips_view(request):
    tips_file = os.path.join(settings.BASE_DIR, "detector", "data", "tips.json")
    with open(tips_file, "r", encoding="utf-8") as f:
        tips = json.load(f)
    return render(request, "tips.html", {"tips": tips})
