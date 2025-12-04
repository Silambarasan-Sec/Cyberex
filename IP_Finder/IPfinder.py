# pip install flask ipapi requests ipwhois
import os
import socket
import ipaddress
import ipapi
import requests
from flask import Flask, request, render_template

try:
    from ipwhois import IPWhois
except ImportError:
    IPWhois = None  # optional dependency for whois lookup


app = Flask(__name__)


def get_geo(ip: str) -> dict:
    """Fetch geolocation data from ipapi with safe defaults."""
    try:
        details = ipapi.location(ip, output="json") or {}
    except Exception:
        details = {}
    return details


def get_whois(ip: str) -> dict:
    """Return whois summary including emails and name servers when available."""
    if not IPWhois:
        return {}

    def parse_rdap_emails(rdap_result):
        emails = set()
        for obj in (rdap_result.get("objects") or {}).values():
            vcard = obj.get("vcardArray") or []
            if len(vcard) < 2:
                continue
            for entry in vcard[1]:
                if len(entry) >= 4 and entry[0] == "email":
                    emails.add(entry[3])
        return list(emails)

    def parse_rdap_nameservers(rdap_result):
        nameservers = rdap_result.get("nameservers") or []
        parsed = []
        for ns in nameservers:
            if isinstance(ns, dict):
                parsed.append(ns.get("ldhName") or ns.get("objectClassName"))
            else:
                parsed.append(str(ns))
        return [n for n in parsed if n]

    # Try RDAP first for richer data
    try:
        rdap = IPWhois(ip).lookup_rdap()
        emails = parse_rdap_emails(rdap)
        nameservers = parse_rdap_nameservers(rdap)
        network = rdap.get("network") or {}
        return {
            "asn": rdap.get("asn"),
            "asn_description": rdap.get("asn_description") or rdap.get("asn_description_ripe"),
            "cidr": network.get("cidr"),
            "name": network.get("name"),
            "description": network.get("remarks"),
            "country": rdap.get("asn_country_code"),
            "emails": emails,
            "nameservers": nameservers,
        }
    except Exception:
        pass

    # Fallback to whois lookup
    try:
        result = IPWhois(ip).lookup_whois()
        nets = result.get("nets") or []
        first_net = nets[0] if nets else {}
        emails = first_net.get("emails")
        if isinstance(emails, str):
            emails = [emails]
        return {
            "asn": result.get("asn"),
            "asn_description": result.get("asn_description"),
            "cidr": first_net.get("cidr"),
            "name": first_net.get("name"),
            "description": first_net.get("description"),
            "country": first_net.get("country"),
            "emails": emails or [],
            "nameservers": [],
        }
    except Exception:
        return {}


def get_ipbase_risk(ip: str):
    """Fetch risk score from ipbase if API key is configured."""
    api_key = "ipb_live_aAGSieGMDnVerwxMkSmfEIm8WQHZu4gtlPdePTON"
    if not api_key:
        return {}, "Missing IPBASE_API_KEY"
    url = "https://api.ipbase.com/v2/info"
    try:
        resp = requests.get(url, params={"ip": ip, "apikey": api_key}, timeout=8)
        if resp.status_code != 200:
            return {}, f"ipbase error {resp.status_code}: {resp.text}"
        data = resp.json().get("data", {}) if resp.content else {}
        security = data.get("security", {})
        return {
            "risk_score": security.get("risk_score"),
            "is_vpn": security.get("is_vpn"),
            "is_tor": security.get("is_tor"),
            "is_proxy": security.get("is_proxy"),
        }, None
    except Exception as exc:
        return {}, f"ipbase request failed: {exc}"


def resolve_ip(value: str):
    """Accept IP or domain; return (ip, is_domain, error_message)."""
    if not value:
        return None, False, "No input provided"
    try:
        ipaddress.ip_address(value)
        return value, False, None  # already an IP
    except ValueError:
        try:
            resolved = socket.gethostbyname(value)
            return resolved, True, None
        except Exception as exc:
            return None, True, f"Domain lookup failed: {exc}"


@app.route('/', methods = ['GET'])
def index():
   return render_template('index.html')


@app.route('/lookup',methods=['POST'])
def lookup():
    raw_input = request.form.get("ip", "").strip()
    resolved_ip, is_domain, resolve_error = resolve_ip(raw_input)

    if resolve_error:
        return render_template("index.html", has_result=False, lookup_error=resolve_error, input_value=raw_input)

    geo = get_geo(resolved_ip)
    whois = get_whois(resolved_ip)
    risk, risk_error = get_ipbase_risk(resolved_ip)

    # Normalize keys for template
    context = {
        "ip": geo.get("ip", resolved_ip),
        "domain": raw_input if is_domain else None,
        "resolved_ip": resolved_ip if is_domain else None,
        "city": geo.get("city"),
        "region": geo.get("region"),
        "country": geo.get("country_name") or geo.get("country"),
        "isp": geo.get("org"),
        "whois": whois,
        "risk": risk,
        "risk_error": risk_error,
        "lookup_error": None,
        "has_result": bool(resolved_ip),
        "input_value": raw_input,
    }
    return render_template("index.html", **context)


if __name__=='__main__':
    app.run(debug=True)
