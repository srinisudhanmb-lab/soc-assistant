"""Threat intel chat assistant: VirusTotal, AbuseIPDB and Shodan InternetDB."""
import base64
import ipaddress
import os
import re
import socket
from urllib.parse import urlsplit

import gradio as gr
import requests


def secret(name):
    """Read an API key from Colab Secrets, else from an environment variable."""
    try:
        from google.colab import userdata
        return userdata.get(name)
    except Exception:
        return os.getenv(name)


def get(url, method="GET", **kw):
    """Return (data, error). data is None with no error when there is no record."""
    try:
        r = requests.request(method, url, timeout=15, **kw)
        if r.status_code == 404:
            return None, None
        if r.status_code != 200:
            return None, f"HTTP {r.status_code}"
        return r.json(), None
    except (requests.RequestException, ValueError) as e:
        return None, type(e).__name__


def virustotal(path):
    key = secret("VT_API_KEY")
    if not key:
        return "no API key", None
    data, err = get(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": key})
    if err or data is None:
        return err or "no record", None
    s = data["data"]["attributes"]["last_analysis_stats"]
    bad, sus = s.get("malicious", 0), s.get("suspicious", 0)
    level = 2 if bad >= 3 else 1 if bad or sus else 0
    return f"{bad} malicious, {sus} suspicious of {sum(s.values())} engines", level


def abuseipdb(ip):
    key = secret("ABUSEIPDB_API_KEY")
    if not key:
        return "no API key", None
    data, err = get("https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": key, "Accept": "application/json"},
                    params={"ipAddress": ip, "maxAgeInDays": 90})
    if err or data is None:
        return err or "no record", None
    d = data["data"]
    score = d["abuseConfidenceScore"]
    level = 2 if score >= 75 else 1 if score >= 25 else 0
    return (f"abuse score {score}/100, {d['totalReports']} reports, "
            f"{d.get('countryCode')}, {d.get('isp')}"), level


def shodan(ip):
    data, err = get(f"https://internetdb.shodan.io/{ip}")
    if err or data is None:
        return err or "no record"
    return (f"ports {data.get('ports') or 'none'}; "
            f"CVEs {', '.join(data.get('vulns', [])[:5]) or 'none listed'}")


def greynoise(ip):
    data, err = get(f"https://api.greynoise.io/v3/community/{ip}")
    if err or data is None:
        return err or "not observed", None if err else 0
    kind = data.get("classification", "unknown")
    level = {"malicious": 2, "suspicious": 1}.get(kind, 0)
    return (f"{kind}; internet scanner: {data.get('noise')}; "
            f"known service: {data.get('riot')}; {data.get('name', '')}"), level


def threatfox(ioc):
    key = secret("ABUSECH_AUTH_KEY")
    if not key:
        return "no API key", None
    data, err = get("https://threatfox-api.abuse.ch/api/v1/", "POST",
                    headers={"Auth-Key": key},
                    json={"query": "search_ioc", "search_term": ioc})
    status = (data or {}).get("query_status")
    if status == "no_result":
        return "not listed", 0
    if status != "ok":
        return err or status or "no record", None
    names = sorted({str(x.get("malware_printable")) for x in data["data"]})
    return "listed as IOC: " + ", ".join(names[:3]), 2


def urlhaus(host):
    key = secret("ABUSECH_AUTH_KEY")
    if not key:
        return "no API key", None
    data, err = get("https://urlhaus-api.abuse.ch/v1/host/", "POST",
                    headers={"Auth-Key": key}, data={"host": host})
    status = (data or {}).get("query_status")
    if status == "no_results":
        return "not listed", 0
    if status != "ok":
        return err or status or "no record", None
    return f"{data.get('url_count')} malware URLs recorded on this host", 1


def otx(kind, value):
    key = secret("OTX_API_KEY")
    if not key:
        return "no API key"
    data, err = get(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{value}/general",
                    headers={"X-OTX-API-KEY": key})
    if err or data is None:
        return err or "no record"
    return f"appears in {data.get('pulse_info', {}).get('count', 0)} threat pulses (context only)"


def scan(target: str) -> str:
    """
    Check a public IP address or URL against threat intelligence sources.

    Args:
        target (str): An IP address, domain or URL
    """
    target = target.strip()
    lines, levels, ip = [], [], None
    try:
        ip = str(ipaddress.ip_address(target))
    except ValueError:
        url = target if "://" in target else "http://" + target
        try:
            host = urlsplit(url).hostname
        except ValueError:
            host = None
        if not host or "." not in host:
            return "Send me a public IP, domain or URL."
        try:
            ip = str(ipaddress.ip_address(host))
        except ValueError:
            try:
                ip = socket.gethostbyname(host)
            except (OSError, UnicodeError):
                lines.append("DNS: could not resolve")
    if ip and not ipaddress.ip_address(ip).is_global:
        return "That is a private or reserved address, so I won't send it to public services."

    def add(name, result):
        text, level = result
        lines.append(f"{name}: {text}")
        levels.append(level)

    try:
        ipaddress.ip_address(target)
        add("VirusTotal", virustotal(f"ip_addresses/{target}"))
    except ValueError:
        if "/" in target:
            url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
            add("VirusTotal URL", virustotal(f"urls/{url_id}"))
        if host != ip:
            add("VirusTotal domain", virustotal(f"domains/{host}"))
        else:
            add("VirusTotal IP", virustotal(f"ip_addresses/{ip}"))
    if ip:
        add("AbuseIPDB", abuseipdb(ip))
        add("GreyNoise", greynoise(ip))
        lines.append(f"Shodan ({ip}): {shodan(ip)}")

    try:
        indicator = str(ipaddress.ip_address(target))
        kind = "IPv6" if ":" in indicator else "IPv4"
    except ValueError:
        indicator, kind = host, "domain"
        if host == ip:
            kind = "IPv6" if ":" in host else "IPv4"
    add("ThreatFox", threatfox(indicator))
    add("URLhaus", urlhaus(indicator))
    lines.append(f"AlienVault OTX: {otx(kind, indicator)}")

    worst = max((x for x in levels if x is not None), default=None)
    if worst == 2:
        verdict = "🔴 MALICIOUS"
    elif worst == 1:
        verdict = "🟠 SUSPICIOUS"
    elif worst == 0 and None not in levels:
        verdict = "🟢 No detections (not a guarantee of safety)"
    else:
        verdict = "⚪ UNKNOWN (some sources had no result)"
    return f"**{verdict}**\n\n" + "\n".join(f"- {line}" for line in lines)


def chat(message, history):
    found = re.findall(r"(?:https?://)?(?:[\w-]+\.)+[\w-]+(?:[/?#:]\S*)?|[0-9a-fA-F]*:[0-9a-fA-F:]+", message)
    if not found:
        return "Paste an IP or URL, for example: `is 8.8.8.8 malicious?`"
    return "\n\n".join(f"### `{t}`\n{scan(t)}" for t in (x.rstrip('.,?!)') for x in found[:2]))


with gr.Blocks() as demo:
    gr.ChatInterface(chat, title="Threat Intel Chat Assistant")
    gr.api(scan)

if __name__ == "__main__":
    demo.launch(share="google.colab" in __import__("sys").modules, mcp_server=True)
